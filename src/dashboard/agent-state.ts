// SPDX-License-Identifier: MIT
// How a mandate's state is shown: a glyph and a word, never colour alone. A pure function of what the server says and
// the clock, so it can be tested as a table.
import type { State } from "./mandate-client";

export type Shown = { glyph: string; word: string; cls: "ok" | "live" | "off" | "warn" };

/** Active mandates that end within this many seconds read "Ends in …" with a half-filled glyph. */
export const ENDING_SOON_S = 2 * 3600;

/** "40 min", "1 h 5 min", "2 days": what is left until `to`, from `now` (both in ms). Never negative. */
export function left(to: number, now: number): string {
  const s = Math.max(0, Math.round((to - now) / 1000));
  if (s < 90) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60), rest = m % 60;
  if (h < 24) return rest ? `${h} h ${rest} min` : `${h} h`;
  const d = Math.floor(h / 24);
  return d === 1 ? "1 day" : `${d} days`;
}

/** `state` is the server's; `until` is when an active mandate ends (ms) and `now` is the clock (ms). */
export function shown(state: State | string, until: number | null, now: number): Shown {
  switch (state) {
    case "open": return { glyph: "◌", word: "Not handed over yet", cls: "off" };
    case "asking": return { glyph: "◐", word: "An agent is asking", cls: "warn" };
    case "active":
    case "assigned":
      if (until !== null && until <= now) return { glyph: "○", word: "Expired", cls: "off" };
      if (until !== null && until - now <= ENDING_SOON_S * 1000) return { glyph: "◐", word: `Ends in ${left(until, now)}`, cls: "warn" };
      return { glyph: "●", word: "Active", cls: "live" };
    case "expired": return { glyph: "○", word: "Expired", cls: "off" };
    case "revoked": return { glyph: "○", word: "Stopped", cls: "off" };
    case "lapsed": return { glyph: "○", word: "Never handed over", cls: "off" };
    case "locked": return { glyph: "✕", word: "Closed: too many requests", cls: "off" };
    default: return { glyph: "○", word: String(state || "Unknown"), cls: "off" };
  }
}

/** Not handed over yet, or being asked for: the mandate still waits for an agent. */
export const waiting = (state: State | string) => state === "open" || state === "asking";
/** Ended without ever being assigned. */
export const dead = (state: State | string) => state === "lapsed" || state === "locked";
