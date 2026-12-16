// SPDX-License-Identifier: MIT

export function timingSafeEqual(a: string, b: string) {
  const ea = new TextEncoder().encode(a), eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

/** Only same-origin paths survive as a post-sign-in target: no scheme, no host, no "//" or "\". */
export function safeNext(raw: string | null | undefined, fallback = "/account"): string {
  if (!raw || raw.length > 512) return fallback;
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\") || /[\u0000-\u001f]/.test(raw)) return fallback;
  return raw;
}

/**
 * The step-up sign-in (prompt=login, see wantsStepUp in src/strength.ts) for a person whose session is too old to add a
 * passkey. It comes back to the Security page of the account. `why` only picks the wording of that page.
 */
export const CONFIRM_TO_ADD_PASSKEY = "/sign-in?prompt=login&why=add-passkey&next=%2Faccount%2Fsecurity";

/** The reason for a step-up that the sign-in page may name. Only values listed here count; anything else is ignored. */
export function stepUpReason(query: URLSearchParams): "add-passkey" | null {
  return query.get("why") === "add-passkey" ? "add-passkey" : null;
}

/** Only the start page and the legal pages are for crawlers, AI crawlers included. */
export const robotsTxt = () =>
  [
    "# Search engines and AI crawlers may read the start page and the legal pages.",
    "User-agent: *",
    "Content-Signal: search=yes, ai-input=yes, ai-train=yes",
    "Allow: /$",
    "Allow: /privacy",
    "Allow: /datenschutz",
    "Allow: /imprint",
    "Allow: /impressum",
    "Disallow: /",
    "",
  ].join("\n");

export type Legal = {
  name: string;
  business?: string;
  street: string;
  city: string;
  country: { en: string; de: string };
  email: string;
  phone?: string;
  vatId?: string;
  authority: string;
};

export function parseLegal(raw?: string): Legal | null {
  if (!raw) return null;
  try {
    const l = JSON.parse(raw) as Legal;
    return l && l.name && l.street && l.city && l.email && l.authority && l.country?.en && l.country?.de ? l : null;
  } catch {
    return null;
  }
}
