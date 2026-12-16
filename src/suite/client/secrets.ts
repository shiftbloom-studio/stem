// SPDX-License-Identifier: MIT
// Browser side of shared secrets (src/suite/secrets/plugin.ts): "Shared with you" and "Share a secret" on the account page.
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

type Received = { id: string; name: string; note: string | null; shared_by: string; shared_at: string; expires_at: string | null; reveals: number; reveals_left: number | null; status: "active" | "used" | "expired" | "revoked" };
type Recipient = { user_id: string; email: string; name: string | null; reveals: number; last_revealed_at: string | null; status: string };
type Shared = { id: string; name: string; note: string | null; created_at: string; expires_at: string | null; max_reveals: number | null; revoked_at: string | null; stored: boolean; recipients: Recipient[] };
type Sharing = { can_share: boolean; teams: { id: string; name: string; stem_wide: boolean }[]; secrets: Shared[] };

const HIDE_AFTER_MS = 60_000;
let hideTimer: ReturnType<typeof setTimeout> | undefined;

function hide(h: Helpers) {
  clearTimeout(hideTimer);
  const input = h.$<HTMLInputElement>("secret-value");
  if (input) input.value = "";
  const box = h.$("secret-shown");
  if (box) box.hidden = true;
}

async function reveal(h: Helpers, s: Received) {
  h.fail(null);
  const prep = await h.$fetch<{ publicKey: Record<string, unknown> }>("/stem/secrets/prepare", { method: "POST", body: { id: s.id } });
  if (prep.error || !prep.data) { h.fail(prep.error?.message || "We couldn't prepare the reveal."); return; }
  let response;
  try {
    response = await startAuthentication({ optionsJSON: prep.data.publicKey as never });
  } catch (e) {
    if (!/cancel|abort|NotAllowed/i.test(String((e as Error).message || e))) h.fail("Your passkey didn't respond. Try again.");
    return;
  }
  const r = await h.$fetch<{ name: string; value: string }>("/stem/secrets/reveal", { method: "POST", body: { id: s.id, response } });
  if (r.error || !r.data) { h.fail(r.error?.message || "That didn't work. Try again."); return; }
  const name = h.$("secret-shown-name"), input = h.$<HTMLInputElement>("secret-value"), box = h.$("secret-shown");
  if (name) name.textContent = r.data.name;
  if (input) input.value = r.data.value;
  if (box) box.hidden = false;
  input?.focus();
  input?.select();
  clearTimeout(hideTimer);
  hideTimer = setTimeout(() => hide(h), HIDE_AFTER_MS);
  void loadReceived(h);
}

export async function loadReceived(h: Helpers) {
  const ul = h.$("secret-list");
  if (!ul) return;
  const res = await h.$fetch<Received[]>("/stem/secrets", { method: "GET" });
  ul.replaceChildren();
  const list = res.data || [];
  if (!list.length) { ul.append(h.li("Nothing shared with you", "Secrets show up here when someone shares one with you.")); return; }
  for (const s of list) {
    const state =
      s.status === "active" ? `${s.reveals_left === null ? "" : s.reveals_left === 1 ? "one reveal left · " : `${s.reveals_left} reveals left · `}${s.expires_at ? `until ${h.fmt(s.expires_at)}` : "no expiry"}`
      : s.status === "used" ? "revealed" : s.status === "revoked" ? "taken back" : "expired";
    const meta = [`from ${s.shared_by}`, s.note || "", state].filter(Boolean).join(" · ");
    const row = h.li(s.name, meta, s.status === "active" ? { label: "Reveal", run: () => void reveal(h, s) } : undefined);
    ul.append(row);
  }
}

async function showTrail(h: Helpers, id: string) {
  const ol = h.$("secret-trail");
  if (!ol) return;
  const r = await h.$fetch<{ action: string; at: string; actor: string | null; subject: string | null; network: string | null }[]>("/stem/secrets/trail", { method: "GET", query: { id } });
  ol.replaceChildren();
  for (const e of r.data || []) {
    const what = e.action === "revealed" ? `${e.actor || "Someone"} revealed it` : e.action === "shared" ? `Shared with ${e.subject || "a deleted account"}` : e.subject ? `Taken back from ${e.subject}` : "Taken back from everyone";
    ol.append(h.li(what, `${h.fmt(e.at)}${e.network ? ` · ${e.network}` : ""}`));
  }
  ol.hidden = false;
}

export async function loadSharing(h: Helpers) {
  const section = h.$("sharing");
  if (!section) return;
  const res = await h.$fetch<Sharing>("/stem/secrets/shared", { method: "GET" });
  const data = res.data;
  // People who shared before but lost their admin role still see (and can take back) what they shared.
  if (!data || (!data.can_share && !data.secrets.length)) { section.hidden = true; return; }
  section.hidden = false;
  const form = h.$<HTMLFormElement>("share-form");
  if (form) form.hidden = !data.can_share;
  const team = h.$<HTMLSelectElement>("share-team");
  if (team && team.options.length <= 1) for (const t of data.teams) team.append(new Option(t.name, t.id));
  const ul = h.$("shared-list");
  if (!ul) return;
  ul.replaceChildren();
  for (const s of data.secrets) {
    const who = s.recipients.map((r) => `${r.email}: ${r.status === "active" ? (r.reveals ? `revealed ${r.reveals}×` : "not revealed yet") : r.status === "used" ? "revealed" : r.status === "revoked" ? "taken back" : "expired"}`).join(", ");
    const state = s.revoked_at ? "taken back" : !s.stored ? "ended" : s.expires_at ? `until ${h.fmt(s.expires_at)}` : "no expiry";
    const row = h.li(s.name, `${state}${s.max_reveals ? ` · ${s.max_reveals === 1 ? "one reveal each" : `${s.max_reveals} reveals each`}` : ""} · ${who}`, s.stored ? {
      label: "Take back",
      run: async () => {
        if (!confirm(`Take "${s.name}" back from everyone? Its encrypted value is deleted at once. Rotate the token too if someone already revealed it.`)) return;
        const r = await h.$fetch("/stem/secrets/revoke", { method: "POST", body: { id: s.id } });
        if (r.error) h.fail(r.error.message || "That didn't work."); else void loadSharing(h);
      },
    } : undefined);
    const more = document.createElement("button");
    more.className = "ob quiet sm"; more.type = "button"; more.textContent = "Trail";
    more.addEventListener("click", () => void showTrail(h, s.id));
    (row.querySelector(".acts") || row).append(more);
    ul.append(row);
  }
}

export function secrets(h: Helpers) {
  if (!h.$("secret-list")) return;
  h.$("secret-copy")?.addEventListener("click", async () => {
    const v = h.$<HTMLInputElement>("secret-value")?.value || "";
    try { await navigator.clipboard.writeText(v); } catch { h.$<HTMLInputElement>("secret-value")?.select(); }
  });
  h.$("secret-hide")?.addEventListener("click", () => hide(h));
  const form = h.$<HTMLFormElement>("share-form");
  form?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const btn = form.querySelector<HTMLButtonElement>("button[type=submit]");
    void h.busy(btn, async () => {
      h.fail(null);
      const f = new FormData(form);
      const days = String(f.get("expires_in_days") || "");
      const body = {
        name: String(f.get("name") || "").trim(),
        value: String(f.get("value") || ""),
        note: String(f.get("note") || "").trim() || null,
        emails: String(f.get("emails") || ""),
        team_id: String(f.get("team_id") || "") || null,
        expires_in_days: days ? Number(days) : null,
        max_reveals: f.get("once") ? 1 : null,
      };
      const r = await h.$fetch<{ id: string; recipients: number }>("/stem/secrets/share", { method: "POST", body });
      if (r.error) { h.fail(r.error.message || "That didn't work. Try again."); return; }
      // The value leaves the page as soon as it's stored.
      form.reset();
      const done = h.$("share-done");
      if (done) { done.textContent = `Shared with ${r.data?.recipients === 1 ? "one person" : `${r.data?.recipients} people`}.`; done.hidden = false; setTimeout(() => { done.hidden = true; }, 3000); }
      void loadSharing(h);
    });
  });
  // Don't leave a revealed value on screen in a tab someone else may look at later.
  document.addEventListener("visibilitychange", () => { if (document.hidden) hide(h); });
  return Promise.all([loadReceived(h), loadSharing(h)]);
}
