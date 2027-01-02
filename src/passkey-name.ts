// SPDX-License-Identifier: MIT
// What a new passkey is called until the person renames it: where it lives, not which computer added it. A security key
// plugged into a Windows PC is a "Security key", not "Windows".
//
// Browsers tell us the kind of authenticator, and for password managers and Windows Hello the product (the AAGUID). For
// security keys they blank the AAGUID unless a site asks for attestation, which shows people an extra prompt. So the
// make of a key stays unknown, and people with several keys give them names on the Security page.
import { getAuthenticatorName, type PasskeyOptions } from "@better-auth/passkey";
import type { BetterAuthPlugin } from "better-auth";
import { createAuthMiddleware, APIError } from "better-auth/api";
import { cleanName, NAME_MAX } from "./util";

const KEY_TRANSPORTS = new Set(["usb", "nfc", "ble", "smart-card"]);

export type Authenticator = { aaguid?: string | null; transports?: readonly string[]; attachment?: string | null; userAgent?: string | null };

/** The device behind a passkey that lives on the device itself. */
function deviceOf(ua: string | null | undefined): string {
  const s = ua || "";
  return /iPhone|iPad/.test(s) ? "iPhone or iPad" : /Android/.test(s) ? "Android" : /Mac OS X/.test(s) ? "Mac" : /Windows/.test(s) ? "Windows" : /Linux/.test(s) ? "Linux" : "Passkey";
}

export function authenticatorLabel(a: Authenticator): string {
  const product = getAuthenticatorName(a.aaguid);
  if (product) return product;
  const transports = a.transports || [];
  if (a.attachment !== "platform") {
    if (transports.some((t) => KEY_TRANSPORTS.has(t))) return "Security key";
    // Another device, over the QR code.
    if (a.attachment === "cross-platform") return transports.includes("hybrid") ? "Phone or tablet" : "Security key";
  }
  return a.attachment === "platform" || transports.includes("internal") ? deviceOf(a.userAgent) : "Passkey";
}

/** `label`, or "label 2", "label 3" … when the account already has a passkey of that name. */
export function freeName(label: string, taken: readonly (string | null | undefined)[]): string {
  const used = new Set(taken);
  let name = label;
  for (let n = 2; used.has(name); n++) name = `${label} ${n}`;
  return name;
}

/** Names a new passkey once it is verified. A name the request brought wins over this one (@better-auth/passkey). */
export const nameNewPasskey: NonNullable<NonNullable<PasskeyOptions["registration"]>["afterVerification"]> = async ({ ctx, verification, user, clientData }) => {
  const label = authenticatorLabel({
    aaguid: verification.registrationInfo?.aaguid,
    transports: clientData.response.transports,
    attachment: clientData.authenticatorAttachment,
    userAgent: ctx.headers?.get("user-agent"),
  });
  const others = await ctx.context.adapter.findMany<{ name: string | null }>({ model: "passkey", where: [{ field: "userId", value: user.id }] });
  return { name: freeName(label, others.map((k) => k.name)) };
};

/** A new name for a passkey follows the same rules as a person's display name. */
export const passkeyNames = () =>
  ({
    id: "stem-passkey-names",
    hooks: {
      before: [
        {
          matcher: (ctx) => ctx.path === "/passkey/update-passkey",
          handler: createAuthMiddleware(async (ctx) => {
            const body = ctx.body as { name?: unknown } | undefined;
            const name = cleanName(body?.name);
            if (!name) throw new APIError("BAD_REQUEST", { code: "INVALID_NAME", message: `Use a name of 1 to ${NAME_MAX} characters, without line breaks or control characters.` });
            return { context: { body: { ...body, name } } };
          }),
        },
      ],
    },
  }) satisfies BetterAuthPlugin;
