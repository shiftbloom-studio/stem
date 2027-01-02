// SPDX-License-Identifier: MIT
// Passkeys are changed from a passkey sign-in. Once an account has a passkey, passkeys of that account are added,
// renamed and removed only by someone who holds one of them; a code by email still signs in everywhere, but doesn't
// change them.
// The first passkey is the exception: an account without one adds it after the email code.
//
// Someone who lost every passkey asks for a reset at /recover-me. Once an operator approved it and gave them the reset
// code, one email-code session gets a short window in which the rule lets it through (src/recovery/reset.ts). So the rule needs operators: with
// OPERATORS empty nobody could approve, and passkeys are changed from any sign-in.
// If the only operator lost every passkey, delete the account's rows in the "passkey" table (wrangler d1 execute);
// the next sign-in with an email code can then add a new one.
import type { BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware, APIError, getSessionFromCtx } from "better-auth/api";
import type { Env } from "../env";
import { strengthClaims } from "../strength";
import { cancelResets, openWindow, recoveryOn } from "../recovery/reset";

/** The answer's code when someone tries to change passkeys from an email-code session. The page shows the message. */
export const PASSKEY_SIGN_IN_NEEDED = "PASSKEY_SIGN_IN_NEEDED";
const CHANGES = new Set(["/passkey/generate-register-options", "/passkey/verify-registration", "/passkey/update-passkey", "/passkey/delete-passkey"]);

type Db = Parameters<typeof strengthClaims>[0];

/** Whether the account has a passkey it could sign in with. Every rule about "has a passkey" asks here. */
export const hasPasskey = async (db: Db, userId: string): Promise<boolean> => !!(await db.findOne<{ id: string }>({ model: "passkey", where: [{ field: "userId", value: userId }] }));

/**
 * Whether this session may add, rename and remove passkeys of its account. `until` is set while an approved reset is
 * what allows it: the moment that window closes.
 */
export async function passkeyAccess(env: Env, db: Db, s: { userId: string; sessionId: string }, now = Date.now()): Promise<{ allowed: boolean; until?: number }> {
  if (!recoveryOn(env)) return { allowed: true };
  if (!(await hasPasskey(db, s.userId))) return { allowed: true };
  if ((await strengthClaims(db, s.sessionId, now)).auth_method === "passkey") return { allowed: true };
  const until = await openWindow(env, s, now);
  return until === null ? { allowed: false } : { allowed: true, until };
}

export const passkeyRule = (env: Env) =>
  ({
    id: "stem-passkey-rule",
    hooks: {
      before: [
        {
          matcher: (ctx) => CHANGES.has(ctx.path || ""),
          handler: createAuthMiddleware(async (ctx) => {
            const s = await getSessionFromCtx(ctx);
            // Signed-out requests are refused by the endpoint itself.
            if (!s) return;
            const access = await passkeyAccess(env, ctx.context.adapter as never, { userId: s.user.id, sessionId: s.session.id });
            if (access.allowed) return;
            throw new APIError("FORBIDDEN", { code: PASSKEY_SIGN_IN_NEEDED, message: "Sign in with one of your passkeys to add, rename or remove a passkey." });
          }),
        },
      ],
      after: [
        {
          // Someone signed in with a passkey, so it isn't lost: an open reset or window of this account ends here.
          matcher: (ctx) => ctx.path === "/passkey/verify-authentication" && recoveryOn(env),
          handler: createAuthMiddleware(async (ctx) => {
            const userId = ctx.context.newSession?.user?.id;
            if (!userId) return;
            try {
              await cancelResets(env, userId, ctx.headers?.get("cf-ray") ?? undefined);
            } catch (e) {
              // Never fail a sign-in over it.
              console.error("[stem] could not cancel an open passkey reset", e);
            }
          }),
        },
      ],
    },
  }) satisfies BetterAuthPlugin;
