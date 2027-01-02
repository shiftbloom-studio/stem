// SPDX-License-Identifier: MIT
// The account dashboard's frame: the seven areas in a side bar (tabs on narrow screens), and the few
// styles and helpers the areas share. The components and the rest of the styling are the kit in src/ui/kit.ts.
import { shell, esc, head, part, flash, avatar, type Flash } from "../kit";
import type { Ui } from "../pages";

export type Area = "overview" | "security" | "teams" | "secrets" | "apps" | "agents" | "data";

/** What every page of the dashboard knows about the person and the deployment. */
export type Base = { ui: Ui; email: string; name: string; csrf: string; flash?: Flash | null };

/** The areas in the order of the navigation. Secrets and Agents only exist where the deployment has them. */
export function areas(ui: Pick<Ui, "mandates" | "secrets">): { key: Area; href: string; label: string; short: string }[] {
  const all: { key: Area; href: string; label: string; short: string; on: boolean }[] = [
    { key: "overview", href: "/account", label: "Overview", short: "Home", on: true },
    { key: "security", href: "/account/security", label: "Security", short: "Security", on: true },
    { key: "teams", href: "/account/teams", label: "Teams", short: "Teams", on: true },
    { key: "secrets", href: "/account/secrets", label: "Secrets", short: "Secrets", on: !!ui.secrets },
    { key: "apps", href: "/account/apps", label: "Apps", short: "Apps", on: true },
    { key: "agents", href: "/account/agents", label: "Agents", short: "Agents", on: !!ui.mandates },
    { key: "data", href: "/account/data", label: "Your data", short: "Data", on: true },
  ];
  return all.filter((a) => a.on);
}

const accountCss = `
.hint{margin:0;font-size:15px;line-height:1.55;color:var(--ink60);max-width:44em}
.card>h2{margin-bottom:var(--s2)}.card>h2+.hint{margin-bottom:var(--s4)}
.card .actions,.part .actions{margin-top:var(--s4)}
.part-b>.actions:first-child{margin-top:0}
.list .acts{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:center}
.live-note{margin:0}.live-note+.small{margin-top:var(--s2)}.live-note .st{margin-right:6px}
.asks{list-style:none;margin:0;padding:0}
.asks>li{display:flex;flex-wrap:wrap;align-items:end;justify-content:space-between;gap:var(--s4) var(--s6);padding-top:18px}
.asks>li+li{margin-top:22px;border-top:1px solid var(--line)}
.asks .main{min-width:0;flex:1 1 20em}
.asks .who{margin:0 0 var(--s2);font-weight:600}
.asks .meta{margin:10px 0 0;font-size:14px;color:var(--ink60)}
.many .ob.go{background:transparent;color:var(--acc);box-shadow:inset 0 0 0 1.5px var(--acc)}
.many .ob.go:hover{background:var(--acc);color:var(--on-acc)}
.words{font-weight:600;overflow-wrap:anywhere}
.big-words{--pad:clamp(14px,1.9vw,26px);display:flex;flex-wrap:wrap;gap:8px 0;margin:0;overflow:hidden;font:600 clamp(23px,2.6vw,30px)/1.2 var(--display);letter-spacing:-.01em}
.big-words span{margin-left:calc(-1*var(--pad) - 1px);padding:2px calc(2*var(--pad)) 2px var(--pad);border-left:1px solid var(--edge)}
.big-words span:last-child{padding-right:0}
.many .big-words{font-size:22px}
.asking-box{padding:22px var(--s5) var(--s5)}
.asking-box p{margin:0}
.asking-box p:first-child strong{color:var(--acc);font:600 22px/1.2 var(--display);letter-spacing:-.01em}
.asking-box .words{display:block;font:600 clamp(20px,2.2vw,25px)/1.35 var(--display);margin:var(--s3) 0 var(--s2)}
.asking-box .actions{margin-top:18px}
.asking-box .ob:not(.quiet){background:var(--acc);color:var(--on-acc)}
.asking-box .ob:not(.quiet):hover{background:var(--acc-hover)}
.idbox{display:flex;flex-wrap:wrap;gap:var(--s3) var(--s5);align-items:center;padding:20px var(--s5)}
.idbox code{flex:1 1 16em;min-width:0;font:500 clamp(14px,3.9vw,17px)/1.5 var(--mono);overflow-wrap:anywhere;word-break:break-all;user-select:all}
pre.cmd{margin:0;font:400 14px/1.6 var(--mono);background:var(--field);border-radius:6px;padding:var(--s4) 18px;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-all}
details.more{border-top:1px solid var(--line);margin-top:var(--s4);padding-top:var(--s2)}
.part-b>details.more:first-child{margin-top:0;border-top:0;padding-top:0}
details.more>summary{cursor:pointer;min-height:44px;display:flex;align-items:center;font:600 16px/1.3 var(--sans);color:var(--ink)}
details.more[open]>summary{margin-bottom:var(--s3)}
.summary-box{padding:20px var(--s5) 22px;margin:0}
.summary-box p{margin:0;font-size:17px;line-height:1.5}
.summary-box h2{margin-bottom:var(--s2)}
fieldset.fld.group{border:1px solid var(--line);border-radius:6px;padding:var(--s4);min-width:0}
fieldset.fld.group>legend{padding:0 var(--s2);font:600 16px/1.3 var(--sans)}
.check .small{margin:0}
progress.meter{display:block;width:100%;max-width:24em;height:8px;margin-top:var(--s2);appearance:none;border:0;border-radius:999px;background:var(--tint);overflow:hidden}
progress.meter::-webkit-progress-bar{background:var(--tint)}
progress.meter::-webkit-progress-value{background:var(--act);border-radius:999px}
progress.meter::-moz-progress-bar{background:var(--act)}
ul.plain{margin:0;padding-left:1.1em}
.stack-sm{display:grid;gap:var(--s3)}
.data .sub{display:block;font-size:14px;line-height:1.4;color:var(--ink60);font-weight:400;margin-top:2px}
.stackv>.gap-lg{margin-top:var(--s5)}
.data time{white-space:nowrap}
.form-flow{display:grid;gap:var(--s4)}
.form-flow .actions{margin-top:0}
@media(min-width:1200px){.form-flow{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);align-items:start;gap:var(--s5)}.form-flow>input{display:none}.new-side{position:sticky;top:var(--s5)}}
@media(max-width:519px){.op-head .acts .ob{width:100%}.actions .ob,.actions form{flex:1 1 100%}.actions form .ob{width:100%}.asks .ob{width:100%}}
`;

/** A time as `9 Dec 2026, 14:05 UTC`. The browser swaps it for the person's own clock (`data-local`). */
export function stamp(v: unknown, short = false): string {
  const ms = v instanceof Date ? v.getTime() : typeof v === "number" ? v : Date.parse(String(v ?? ""));
  if (!Number.isFinite(ms)) return `<span class="dim">—</span>`;
  const d = new Date(ms);
  const day = `${d.getUTCDate()} ${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getUTCMonth()]}`;
  const clock = `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
  // `short` is for table cells: no year, so it fits a narrow column. The full time is in the tooltip.
  return short
    ? `<time datetime="${d.toISOString()}" data-local="short" title="${day} ${d.getUTCFullYear()}, ${clock} UTC">${day}, ${clock} UTC</time>`
    : `<time datetime="${d.toISOString()}" data-local>${day} ${d.getUTCFullYear()}, ${clock} UTC</time>`;
}

/** One row of a list: a name, a line of detail (already escaped HTML), and the row's buttons. */
export const item = (main: string, meta: string, actions = "") =>
  `<li><div class="main"><strong>${esc(main)}</strong><span class="meta">${meta}</span></div>${actions ? `<div class="acts">${actions}</div>` : ""}</li>`;

/** A button that only exists with JavaScript: the page ships it hidden and /assets/app.js shows it and wires it up. */
export const jsButton = (act: string, label: string, data: Record<string, string> = {}, cls = "ob quiet sm", aria = "") =>
  `<button class="${cls}" type="button" data-act="${esc(act)}"${Object.entries(data).map(([k, v]) => ` data-${k}="${esc(v)}"`).join("")}${aria ? ` aria-label="${esc(aria)}"` : ""} hidden>${esc(label)}</button>`;

/** The note under an area whose changes need a script. Reading works without it. */
export const needsScript = (what: string) => `<noscript><p class="flash info" role="note"><span>${esc(what)} needs JavaScript. Everything on this page can still be read without it.</span></p></noscript>`;

/** An agent that waits for the person's answer: the mandate's name, the words it shows, and where to answer. `note` is HTML. */
export type Asking = { name: string; words: string[]; href: string; note?: string };

/** The requests that wait for the person: the one thing on a page that should stand out. Nothing when nobody asks. */
export function askPanel(asks: Asking[]) {
  if (!asks.length) return "";
  const one = asks.length === 1;
  const rows = asks.map((a) => `<li><div class="main">${one ? "" : `<p class="who">${esc(a.name)}</p>`}<p class="big-words" aria-label="${esc(a.words.join(", "))}">${a.words.map((w) => `<span>${esc(w)}</span>`).join(" ")}</p>${a.note ? `<p class="meta">${a.note}</p>` : ""}</div><a class="ob go" href="${esc(a.href)}"${one ? "" : ` aria-label="${esc(`Review the request for ${a.name}`)}"`}>Review the request</a></li>`);
  return `<section class="ask${one ? "" : " many"}" aria-labelledby="needs-h"><h2 id="needs-h">${one ? `${esc(asks[0].name)} is asking` : `${asks.length} agents are asking`}</h2><p>${one ? "An agent wants access. Compare these words with the ones it shows you." : "Each one wants access. Compare the words with the ones the agent shows you."}</p><ul class="asks">${rows.join("")}</ul></section>`;
}

export type Frame = Base & { area: Area; title: string; body: string; /** `data-` attributes for the body. */ data?: Record<string, string>; headExtra?: string; /** How many agents ask, on the pages that know it. */ asking?: number };

/** The frame around every area: navigation, result and error messages (filled by /assets/app.js), and the page itself. */
export function frame(o: Frame) {
  const live = `<p class="sr" id="live" role="status" aria-live="polite"></p><p class="flash ok" id="result" role="status" hidden></p><p class="flash err" id="error" role="alert" hidden></p>`;
  return shell({
    title: `${o.title} · your account · stem.`,
    nav: { items: areas(o.ui).map((a) => (a.key === "agents" && o.asking ? { ...a, waiting: { n: o.asking, what: "request" } } : a)), current: o.area, label: "Your account" },
    me: `${avatar(o.name || o.email)}${o.name ? `<b>${esc(o.name)}</b>` : ""}<span>${esc(o.email)}</span>`,
    legal: o.ui.legal,
    script: "account",
    flash: o.flash,
    body: `${live}${o.body}`,
    css: accountCss,
    clearance: o.ui.turnstileSiteKey,
    jsOptional: true,
    head: o.headExtra,
    data: o.data,
  });
}

export { head, part, esc };
