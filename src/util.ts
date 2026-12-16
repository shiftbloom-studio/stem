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

/** The longest display name stem keeps. The account page cuts to the same length before it sends. */
export const NAME_MAX = 80;
// Control characters, line and paragraph separators, and the characters that reorder text (bidirectional overrides and
// isolates). None of them belongs in a name that is printed in pages and emails.
const NOT_IN_A_NAME = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;

/**
 * A display name as stem stores it: trimmed, at most NAME_MAX characters, and printable. Returns null for anything
 * else, so callers answer with one message.
 */
export function cleanName(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const name = raw.trim();
  // Counted in characters, not UTF-16 units. A character takes at most two units, which bounds the work first.
  if (name.length > NAME_MAX * 2 || [...name].length > NAME_MAX || NOT_IN_A_NAME.test(name)) return null;
  return name;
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

const AI_TRAINING_BOTS = ["GPTBot", "ClaudeBot", "anthropic-ai", "CCBot", "Google-Extended", "Applebot-Extended", "Bytespider", "Amazonbot", "meta-externalagent", "cohere-ai", "MistralAI-Training", "Diffbot"];

/** Only the start page is for search engines. AI training is not allowed anywhere. */
export const robotsTxt = () =>
  [
    "# Search engines may list the start page. Training AI models on this site is not allowed.",
    "User-agent: *",
    "Content-Signal: search=yes, ai-input=no, ai-train=no",
    "Allow: /$",
    "Allow: /privacy",
    "Allow: /datenschutz",
    "Allow: /imprint",
    "Allow: /impressum",
    "Disallow: /",
    "",
    ...AI_TRAINING_BOTS.map((b) => `User-agent: ${b}`),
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
