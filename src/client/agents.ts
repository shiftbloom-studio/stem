// SPDX-License-Identifier: MIT
// Browser side of the agents area. Everything there is a server-rendered page that works without a script; this adds
// two things: on the page that hands a mandate's ID to an agent, the line that says when an agent asks (polled every
// few seconds, announced politely, focus never moved), and on the new-mandate form, the summary in plain words, which
// the server writes (/account/agents/new/summary) so the words exist in one place only.
import { mandates, confirmHref, type Send, type Draft } from "../dashboard/mandate-client";

type Fetch = <T>(path: string, init: { method: "GET" | "POST"; body?: unknown; query?: Record<string, string> }) => Promise<{ data: T | null; error: { message?: string; code?: string; status?: number } | null }>;
type Helpers = { $fetch: Fetch; $: <T extends HTMLElement = HTMLElement>(id: string) => T | null };

const POLL_MS = 3000;

/** The page's own session carries the call: Better Auth's client puts the base path in front. */
const sendFrom = (h: Helpers): Send => async (method, path, o) => {
  const r = await h.$fetch(path, { method, body: o?.body, query: o?.query });
  return r.error ? { status: r.error.status || 500, body: r.error } : { status: 200, body: r.data };
};

const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, cls?: string) => {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

function watchDraft(h: Helpers) {
  const id = document.body.dataset.draft;
  const found = h.$("ask-status");
  if (!id || !found) return;
  const box: HTMLElement = found;
  const api = mandates(sendFrom(h));
  let timer: ReturnType<typeof setTimeout> | undefined;

  const paint = (children: Node[]) => box.replaceChildren(...children);
  const waiting = () => {
    const p = el("p", undefined, "live-note");
    p.append(el("strong", "No agent has asked yet."), " When one does, it shows up here and you confirm it with your passkey.");
    delete box.dataset.ask;
    box.className = "";
    paint([p]);
  };
  const asking = (d: Draft) => {
    const a = d.asking;
    if (!a || box.dataset.ask === a.request_id) return;
    box.dataset.ask = a.request_id;
    box.className = "asking-box";
    const p = el("p");
    const words = el("strong", a.words.join(" · "), "words");
    words.setAttribute("aria-label", a.words.join(", "));
    const when = a.at ? new Date(a.at).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }) : "";
    let from = "";
    try { from = a.country ? new Intl.DisplayNames(["en"], { type: "region" }).of(a.country.toUpperCase()) || a.country : ""; } catch { from = a.country || ""; }
    p.append(el("strong", "An agent is asking now:"));
    const small = el("p", `Asked ${when}${from ? `, from ${from}` : ""}.`, "small");
    const link = el("a", "Review and confirm", "ob");
    link.href = confirmHref(a);
    const row = el("div", undefined, "actions");
    row.append(link);
    paint([p, words, small, row]);
  };
  const ended = (text: string, href: string, label: string) => {
    const p = el("p", text + " ");
    const a = el("a", label);
    a.href = href;
    p.append(a);
    delete box.dataset.ask;
    box.className = "";
    paint([p]);
  };

  async function tick() {
    if (document.hidden) { timer = setTimeout(tick, POLL_MS); return; }
    const r = await api.draft(id!);
    if (r.ok) {
      const d = r.value;
      if (d.state === "asking") asking(d);
      else if (d.state === "open") { if (box.dataset.ask) waiting(); }
      else if (d.state === "assigned" || d.state === "active") { ended("Handed over. Your agent has its mandate.", `/account/agents/${encodeURIComponent(id!)}`, "Open the details"); return; }
      else if (d.state === "lapsed" || d.state === "locked" || d.state === "discarded") { ended("This mandate has ended. Nothing was allowed.", "/account/agents", "Back to your agents"); return; }
    }
    timer = setTimeout(tick, POLL_MS);
  }
  timer = setTimeout(tick, POLL_MS);
  addEventListener("pagehide", () => clearTimeout(timer), { once: true });
}

function liveSummary(h: Helpers) {
  const url = document.body.dataset.summary;
  const form = h.$<HTMLFormElement>("mandate-form");
  const out = h.$("summary");
  if (!url || !form || !out) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let latest = 0;
  const update = async () => {
    const q = new URLSearchParams();
    for (const [k, v] of new FormData(form)) if (typeof v === "string" && k !== "_csrf") q.append(k, v);
    const mine = ++latest;
    try {
      const res = await fetch(`${url}?${q}`, { credentials: "same-origin", headers: { accept: "text/plain" } });
      if (res.ok && mine === latest) out.textContent = await res.text();
    } catch { /* the sentence stays as it was */ }
  };
  const later = () => { clearTimeout(timer); timer = setTimeout(update, 250); };
  form.addEventListener("input", later);
  form.addEventListener("change", later);
}

export function agents(h: Helpers) {
  watchDraft(h);
  liveSummary(h);
}
