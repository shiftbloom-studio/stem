// SPDX-License-Identifier: MIT
// Per-address limits for email codes. Per-IP limits alone don't stop someone who rotates IPs:
// every fresh code would bring five more guesses. These counters follow the address instead.
import type { BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware, APIError } from "better-auth/api";

/** Codes one address can get: one per minute, ten per day. */
export const SEND_INTERVAL_MS = 60_000;
export const SENDS_PER_DAY = 10;
/** Wrong or right, verification attempts per address per day across all its codes. */
export const VERIFY_PER_DAY = 15;
/** How long a code lives (matches emailOTP's expiresIn). Only attempts while a code may be pending count. */
export const CODE_LIFETIME_MS = 600_000;
const DAY_MS = 24 * 3600 * 1000;

const SEND_PATH = "/email-otp/send-verification-otp";
const VERIFY_PATHS = new Set(["/sign-in/email-otp", "/email-otp/verify-email", "/email-otp/check-verification-otp"]);

type Row = { id: string; key: string; windowStart: Date; sends: number; verifies: number; lastSend: Date | null };

/** SHA-256 of the lowercased address: the key of its counters. */
export async function emailKey(email: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(email.trim().toLowerCase()));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Codes of the limiter's refusals. The page reads these; the messages stay human. */
export const EMAIL_WAIT_CODE = "EMAIL_RATE_LIMITED";
/** The address is done for today (daily sends or daily verification attempts used up). */
export const EMAIL_DAILY_CODE = "EMAIL_DAILY_LIMIT";

const tooMany = (message: string, code = EMAIL_WAIT_CODE) => new APIError("TOO_MANY_REQUESTS", { code, message });

export const emailLimits = () =>
  ({
    id: "stem-email-limits",
    schema: {
      emailLimit: {
        fields: {
          // SHA-256 of the lowercased address, so addresses without an account aren't stored in clear.
          key: { type: "string", unique: true, required: true },
          windowStart: { type: "date", required: true },
          sends: { type: "number", required: true },
          verifies: { type: "number", required: true },
          lastSend: { type: "date", required: false },
        },
      },
    },
    hooks: {
      before: [
        {
          matcher: (ctx) => ctx.path === SEND_PATH || VERIFY_PATHS.has(ctx.path || ""),
          handler: createAuthMiddleware(async (ctx) => {
            const email = typeof ctx.body?.email === "string" ? ctx.body.email : "";
            if (!email) return;
            const db = ctx.context.adapter;
            const key = await emailKey(email);
            const now = Date.now();
            const byKey = [{ field: "key", value: key }];
            // Two first requests for one address can arrive together: the unique key lets one of them create the row.
            const fresh = async (): Promise<Row> => {
              try {
                return await db.create<Omit<Row, "id">, Row>({ model: "emailLimit", data: { key, windowStart: new Date(now), sends: 0, verifies: 0, lastSend: null } });
              } catch (e) {
                const made = await db.findOne<Row>({ model: "emailLimit", where: byKey });
                if (!made) throw e;
                return made;
              }
            };
            let row = await db.findOne<Row>({ model: "emailLimit", where: byKey });
            if (!row) {
              row = await fresh();
              // Now and then, forget counters nobody has touched for two days.
              if (Math.random() < 0.02) await db.deleteMany({ model: "emailLimit", where: [{ field: "windowStart", operator: "lt", value: new Date(now - 2 * DAY_MS) }] });
            }
            if (now - new Date(row.windowStart).getTime() > DAY_MS) {
              // A new day for this address. The guard lets one request start it; the others read what it wrote.
              // A counter this old may be cleaned up in the same moment: the request then counts on a new one.
              const old = [{ field: "id", value: row.id }];
              const cutoff = new Date(now - DAY_MS);
              row =
                (await db.incrementOne<Row>({ model: "emailLimit", where: [...old, { field: "windowStart", operator: "lt", value: cutoff }], increment: {}, set: { windowStart: new Date(now), sends: 0, verifies: 0 } })) ??
                (await db.findOne<Row>({ model: "emailLimit", where: old })) ??
                (await fresh());
            }
            const byId = [{ field: "id", value: row.id }];
            if (row.verifies >= VERIFY_PER_DAY) throw tooMany("Too many attempts for this address. Try again tomorrow.", EMAIL_DAILY_CODE);
            if (ctx.path === SEND_PATH) {
              if (row.lastSend && now - new Date(row.lastSend).getTime() < SEND_INTERVAL_MS) throw tooMany("We just sent a code. Wait a minute before asking for another.");
              if (row.sends >= SENDS_PER_DAY) throw tooMany("That's a lot of codes for one day. Try again tomorrow.", EMAIL_DAILY_CODE);
              // Counted in one statement that only applies to the count this request saw, so every send is counted exactly once.
              const counted = await db.incrementOne<Row>({ model: "emailLimit", where: [...byId, { field: "sends", value: row.sends }], increment: { sends: 1 }, set: { lastSend: new Date(now) } });
              if (!counted) throw tooMany("We just sent a code. Wait a minute before asking for another.");
            } else if (row.lastSend && now - new Date(row.lastSend).getTime() <= CODE_LIFETIME_MS) {
              // Guesses with no code out can't succeed, so they don't count. Otherwise anyone could lock an
              // address out for a day with a few requests, without ever passing the bot check on sending.
              // The daily allowance is part of the statement, so every counted attempt is one of the fifteen.
              const counted = await db.incrementOne<Row>({ model: "emailLimit", where: [...byId, { field: "verifies", operator: "lt", value: VERIFY_PER_DAY }], increment: { verifies: 1 } });
              if (!counted) throw tooMany("Too many attempts for this address. Try again tomorrow.", EMAIL_DAILY_CODE);
            }
          }),
        },
      ],
    },
  }) satisfies BetterAuthPlugin;
