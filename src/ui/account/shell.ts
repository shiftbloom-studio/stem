// SPDX-License-Identifier: MIT
// The account dashboard's frame: the seven areas in a side navigation (a tab bar on narrow screens), and the few
// styles and helpers the areas share. The components and the rest of the styling are the kit in src/ui/kit.ts.
import { shell, esc, head, flash, type Flash } from "../kit";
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
.hint{margin:0;font-size:14px;color:var(--ink60);max-width:44em}
.card>.hint+*,.card>h2+.hint{margin-top:0}
.card>h2{margin-bottom:var(--s2)}.card>h2+.hint{margin-bottom:var(--s4)}
.card.quiet{background:transparent;border-style:dashed}
.card.quiet>.hint:last-child{margin-bottom:0}
.card .actions{margin-top:var(--s4)}
.stats.n4{grid-template-columns:repeat(2,minmax(0,1fr))}
@media(min-width:780px){.stats.n4{grid-template-columns:repeat(4,minmax(0,1fr))}}
@media(max-width:339px){.stats.n4{grid-template-columns:1fr}}
.stat .value{overflow-wrap:anywhere}
.list .acts{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:center}
.list.rowcards li{align-items:flex-start}
.live-note{margin:0}
.needs{border:1px solid var(--root);background:var(--blush);border-radius:16px;padding:var(--s5)}
.needs h2{margin-bottom:var(--s3)}
.needs .list li{border-top-color:rgba(200,16,64,.25)}
.words{font:500 15px/1.4 var(--mono);overflow-wrap:anywhere}
.asking-box .words{display:block;font-size:clamp(18px,5vw,24px);margin:var(--s2) 0}
.idbox{display:flex;flex-wrap:wrap;gap:var(--s3);align-items:center;background:var(--warm);border-radius:16px;padding:var(--s4) var(--s5)}
.idbox code{flex:1 1 18em;min-width:0;font:500 clamp(14px,3.9vw,17px)/1.5 var(--mono);overflow-wrap:anywhere;word-break:break-all;user-select:all}
pre.cmd{margin:0;font:400 13px/1.6 var(--mono);background:var(--ink);color:#fff;border-radius:12px;padding:var(--s4);white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-all}
details.more{border-top:1px solid var(--line);margin-top:var(--s4);padding-top:var(--s2)}
details.more>summary{cursor:pointer;min-height:44px;display:flex;align-items:center;font:500 15px/1.3 var(--sans);color:var(--ink)}
details.more[open]>summary{margin-bottom:var(--s3)}
.summary-box{background:var(--warm);border-radius:12px;padding:var(--s4);margin:0}
.summary-box p{margin:0;font-size:15px}
.summary-box .label{display:block;margin-bottom:var(--s2)}
fieldset.fld.group{border:1px solid var(--line);border-radius:12px;padding:var(--s4);min-width:0}
fieldset.fld.group>legend{padding:0 var(--s2);font:600 15px/1.3 var(--sans)}
.check .small{margin:0}
.kv.wide{grid-template-columns:max-content minmax(0,1fr)}
progress.meter{display:block;width:100%;max-width:24em;height:8px;margin-top:var(--s2);appearance:none;border:0;border-radius:999px;background:var(--warm);overflow:hidden}
progress.meter::-webkit-progress-bar{background:var(--warm)}
progress.meter::-webkit-progress-value{background:var(--ink);border-radius:999px}
progress.meter::-moz-progress-bar{background:var(--ink)}
ul.plain{margin:0;padding-left:1.1em}
.stack-sm{display:grid;gap:var(--s3)}
.data .sub{display:block;font-size:13px;line-height:1.4;color:var(--ink60);font-weight:400;margin-top:2px}
.stackv>.gap-lg{margin-top:var(--s5)}
.data time{white-space:nowrap}
.form-flow{display:grid;gap:var(--s4)}
.form-flow .actions{margin-top:0}
@media(min-width:1200px){.form-flow{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);align-items:start;gap:var(--s5)}.form-flow>input{display:none}.new-side{position:sticky;top:var(--s5)}}
.crumbs+.op-head{margin-top:0}
.asking-box{border-left:3px solid var(--root);background:var(--blush);border-radius:12px;padding:var(--s3) var(--s4)}
.asking-box p{margin:0}
.asking-box .actions{margin-top:var(--s3)}
@media(max-width:519px){.op-head .acts .ob{width:100%}.actions .ob{flex:1 1 100%}}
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

export type Frame = Base & { area: Area; title: string; body: string; /** `data-` attributes for the body. */ data?: Record<string, string>; headExtra?: string; operator?: boolean };

/** The frame around every area: navigation, result and error messages (filled by /assets/app.js), and the page itself. */
export function frame(o: Frame) {
  const live = `<p class="sr" id="live" role="status" aria-live="polite"></p><p class="flash ok" id="result" role="status" hidden></p><p class="flash err" id="error" role="alert" hidden></p>`;
  return shell({
    title: `${o.title} · your account · stem.`,
    nav: { items: areas(o.ui), current: o.area, label: "Your account", heading: "your account" },
    right: `<span class="small">${esc(o.email)}</span>`,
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

export { head, esc };
