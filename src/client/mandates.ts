// SPDX-License-Identifier: MIT
// Browser side of mandates: the approval page. The agents area of the account dashboard is rendered on the server
// (src/dashboard); its small script is in ./agents.ts.
import { startAuthentication } from "@simplewebauthn/browser";

type Fetch = <T>(path: string, init: { method: "GET" | "POST"; body?: unknown; query?: Record<string, string> }) => Promise<{ data: T | null; error: { message?: string; code?: string; status?: number } | null }>;
type Helpers = {
  $fetch: Fetch;
  $: <T extends HTMLElement = HTMLElement>(id: string) => T | null;
  fail: (msg: string | null) => void;
  busy: <T>(btn: HTMLButtonElement | null, fn: () => Promise<T>) => Promise<T | undefined>;
  li: (main: string, meta: string, action?: { label: string; run: () => void }) => HTMLLIElement;
  fmt: (d: string | Date) => string;
};

/** The challenge is SHA-256 of the canonical mandate. Check it here too, so the page signs only what it got. */
const canon = (v: unknown): string =>
  Array.isArray(v) ? `[${v.map(canon).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v as object).filter((k) => (v as Record<string, unknown>)[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(",")}}`
  : JSON.stringify(v);
async function challengeOf(core: unknown) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canon(core))));
  let s = "";
  for (const x of d) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/={1,2}$/, "");
}

export function approveMandate(h: Helpers) {
  const id = document.body.dataset.request || "";
  const approve = h.$<HTMLButtonElement>("approve"), deny = h.$<HTMLButtonElement>("deny");
  // The device flow's page: the button waits until the person says their agent shows the same words.
  const match = h.$<HTMLInputElement>("words-match");
  if (match && approve) match.addEventListener("change", () => { approve.disabled = !match.checked; });
  approve?.addEventListener("click", () => h.busy(approve, async () => {
    h.fail(null);
    const prep = await h.$fetch<{ mandate: unknown; publicKey: { challenge: string; rpId: string; allowCredentials: { id: string; type: "public-key"; transports?: string[] }[]; userVerification: "required"; timeout: number } }>("/mandates/prepare", { method: "POST", body: { request_id: id } });
    if (prep.error || !prep.data) { h.fail(prep.error?.message || "We couldn't prepare the mandate."); return; }
    if ((await challengeOf(prep.data.mandate)) !== prep.data.publicKey.challenge) { h.fail("The terms don't match what would be signed. Nothing was signed."); return; }
    let response;
    try {
      response = await startAuthentication({ optionsJSON: prep.data.publicKey as never });
    } catch (e) {
      if (!/cancel|abort|NotAllowed/i.test(String((e as Error).message || e))) h.fail("Your passkey didn't respond. Try again.");
      return;
    }
    const r = await h.$fetch("/mandates/approve", { method: "POST", body: { request_id: id, response } });
    if (r.error) { h.fail(r.error.message || "That didn't work. Try again."); return; }
    location.assign("/mandates/done");
  }));
  deny?.addEventListener("click", () => h.busy(deny, async () => {
    const r = await h.$fetch("/mandates/deny", { method: "POST", body: { request_id: id } });
    if (r.error) { h.fail(r.error.message || "That didn't work. Try again."); return; }
    location.assign("/mandates/done");
  }));
}
