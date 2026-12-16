// SPDX-License-Identifier: MIT
// Who is an operator. The identity provider decides this itself, from OPERATORS: the dashboard's gate asks here
// (src/suite/operator/gate.ts), and so does the rule for an operator's own passkeys (./passkeys.ts).
import type { Env } from "../env";

/** How recent the passkey sign-in must be. The same 15 minutes as Better Auth's session.freshAge in src/auth.ts. */
export const OPERATOR_FRESH_S = 15 * 60;

/** The addresses in OPERATORS, lowercase. */
export const operatorEmails = (env: Env): Set<string> => new Set((env.OPERATORS || "").split(",").map((e) => e.trim().toLowerCase()).filter(Boolean));

/** Only verified accounts count: an unconfirmed account made for an address it doesn't control is nobody. */
export const isOperatorUser = (env: Env, user: { email: string; emailVerified?: boolean | null }) => !!user.emailVerified && operatorEmails(env).has(user.email.trim().toLowerCase());
