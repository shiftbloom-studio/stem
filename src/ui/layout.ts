// SPDX-License-Identifier: MIT
// The look of every page: charcoal, with surfaces one shade lighter for what lies on it and a shade darker for fields.
// The dashboards stand on a deep blue ground: the side bar on it, the page on a charcoal sheet. White for statements,
// a softer white to read. Blue comes in three steps: a deep one for the ground, the counts and the one block that
// matters most, the full blue for the button, and the light blue for what waits for the person and for where they
// are. Red only for what failed or can't be undone. The flower is the one place with a gradient. Source Serif 4 for
// statements, Outfit to read and for the interface, JetBrains Mono for codes and ids.
import { bloomSvg } from "../bloom";
import { esc } from "./html";

/** Source link: people using stem over a network are offered the source. Forks: point this at your repo. */
export const SOURCE_URL = "https://github.com/shiftbloom-studio/stem";

export const css = `
:root{--ink:#FFFFFF;--text:#E4E7EC;--ink60:#A9B1BC;--ink40:rgba(255,255,255,.42);--line:rgba(187,205,229,.15);--edge:#6E7C90;--paper:#222222;--warm:#2A2C2F;--field:#1B1C1E;--act:#639FAB;--tint:#263A4E;--focus:#BBCDE5;
--acc:#BBCDE5;--acc-hover:#D3DFF0;--on-acc:#222222;--bad:#FF8FA3;--bad-btn:#B01238;--bad-hover:#8C0C2B;--bad-bg:#4A1D27;--deep:#1F3B56;--deep-hover:#24476A;--deep-line:#38526D;--deep-dim:#8FA3BA;--warm-line:#3B3F45;--hair:rgba(187,205,229,.1);--deep-edge:rgba(187,205,229,.14);--ask-edge:rgba(187,205,229,.45);--on-deep:#C7D3E3;--rail:#15273B;
--btn:#1C5D99;--btn-hover:#2668A8;--btn-active:#17466F;--btn-off:#34363A;--btn-edge:#4A8CCB;
--display:"Source Serif 4",ui-serif,Georgia,serif;--sans:"Outfit",ui-sans-serif,system-ui,sans-serif;--mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace;
--ease:cubic-bezier(.22,1.1,.36,1);--settle:cubic-bezier(.4,0,.2,1)}
:root{color-scheme:dark}*{box-sizing:border-box}[hidden]{display:none!important}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--text);font:16px/1.65 var(--sans);-webkit-font-smoothing:antialiased}
::selection{background:var(--tint)}
a{color:inherit;text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:.22em}
a:hover{text-decoration-thickness:2px}
.wrap{max-width:1040px;margin:0 auto;padding:0 clamp(20px,5vw,48px);min-height:100vh;display:flex;flex-direction:column}
main{flex:1}
.label{display:inline-block;font:500 15px/1.4 var(--sans);color:var(--ink60)}.label:not(.as-is)::first-letter{text-transform:uppercase}
.top{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:22px 0;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:12px;color:var(--ink);text-decoration:none}
.brand .word{font:600 20px/1 var(--sans);letter-spacing:-.02em}@media(min-width:640px){.brand .word{font-size:22.4px}}
h1,h2{color:var(--ink);font-family:var(--display);font-weight:600;letter-spacing:-.012em;line-height:1.1;margin:0;text-wrap:balance}
h1{font-size:clamp(32px,4.4vw,50px)}h2{font-size:22px;line-height:1.2}
.lead{font-size:17px;color:var(--ink60);margin:16px 0 0;max-width:32em}
.btn{appearance:none;border:0;border-radius:10px;background:var(--btn);color:#fff;box-shadow:inset 0 0 0 1px var(--btn-edge);font:600 15px/1 var(--sans);padding:14px 22px;min-height:44px;cursor:pointer;transition:background .24s var(--settle),transform .24s var(--ease);display:inline-flex;align-items:center;justify-content:center;gap:8px;text-decoration:none}
.btn:hover{background:var(--btn-hover)}.btn:active{background:var(--btn-active);transform:scale(.97)}.btn[disabled]{background:var(--btn-off);color:var(--ink60);box-shadow:none;cursor:default;transform:none}
.btn.ghost{background:transparent;color:var(--ink);box-shadow:inset 0 0 0 1px var(--ink)}.btn.ghost:hover{background:var(--ink);color:#222222}.btn.ghost:active{background:var(--ink60);color:#222222}.btn.ghost[disabled]{background:transparent;color:var(--ink60);box-shadow:inset 0 0 0 1px var(--ink60)}
.btn[aria-busy=true]{cursor:progress}.btn.sm{padding:9px 14px;font-size:13px}.btn.wide{width:100%}
.linkbtn{appearance:none;border:0;background:none;padding:0;font:inherit;color:var(--ink);cursor:pointer;text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:.22em}.linkbtn:hover{text-decoration-thickness:2px}
.btn:focus-visible,a:focus-visible,button:focus-visible,#resend-check:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
#confirm-needed:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
#confirm-needed{margin-top:12px}#confirm-needed p{margin:0}#confirm-needed .btn{justify-self:start}
input,textarea,select{font:16px/1.5 var(--sans);color:var(--ink);background:var(--field);border:1px solid var(--edge);border-radius:10px;padding:11px 14px;width:100%;transition:border-color .24s var(--settle),box-shadow .24s var(--settle)}
input:focus,textarea:focus,select:focus{outline:0;border-color:var(--act);box-shadow:0 0 0 3px var(--tint)}
input[type=checkbox]{width:20px;height:20px;flex:none;margin:0;padding:0;accent-color:var(--act)}
input.code{font:500 26px/1.2 var(--mono);letter-spacing:.32em;text-align:center}
label.f{display:grid;gap:6px;font:500 14px/1.3 var(--sans)}
.panel{background:var(--warm);border-radius:12px;padding:clamp(20px,3vw,32px);box-shadow:inset 0 0 0 1px var(--hair)}
.lead+.panel{margin-top:28px}
.panel.deep{--ink:#FFFFFF;--ink60:#C7D3E3;--focus:#BBCDE5;background:var(--deep);color:var(--ink);box-shadow:inset 0 0 0 1px var(--deep-edge)}
.panel.deep .ask-h{margin:0;color:var(--acc);font:600 20px/1.2 var(--display);letter-spacing:-.01em}
.panel.deep .ask-words{margin:0;font:600 clamp(20px,2.2vw,25px)/1.35 var(--display);letter-spacing:-.01em}
.stack{display:grid;gap:16px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.resend{display:flex;flex-wrap:wrap;align-items:center;gap:4px 14px}.resend .linkbtn{min-height:44px;padding:0 8px}
.btn[aria-disabled=true]{cursor:default}.btn.ghost[aria-disabled=true]{color:var(--ink60);box-shadow:inset 0 0 0 1px var(--ink60)}.btn.ghost[aria-disabled=true]:hover{background:transparent;color:var(--ink60)}.btn.ghost[aria-disabled=true]:active{transform:none;background:transparent}
.small{font-size:13px;color:var(--ink60);margin:0}
.err{color:var(--bad);font-size:14px;margin:0}.nojs{margin-top:24px}
.or{display:flex;align-items:center;gap:12px;color:var(--ink60);font:500 14px/1 var(--sans)}.or:before,.or:after{content:"";flex:1;height:1px;background:var(--line)}
.seedlist{list-style:none;padding:0;margin:0;display:grid;gap:10px}.seedlist li{position:relative;padding-left:20px}.seedlist li:before{content:"";position:absolute;left:2px;top:.62em;width:7px;height:7px;border-radius:50%;background:var(--act)}
.split{display:grid;grid-template-columns:1.05fr 1fr;gap:clamp(24px,5vw,64px);padding:clamp(32px,6vw,72px) 0 0;align-items:start}
@media (max-width:780px){.split{grid-template-columns:1fr}}
.rows{display:grid;gap:0;margin:0;padding:0;list-style:none}.rows li{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 0;border-top:1px solid var(--line)}.rows li:first-child{border-top:0}
.rows .meta{font:400 14px/1.4 var(--sans);color:var(--ink60)}
.pill{display:inline-block;background:var(--tint);color:var(--ink);border-radius:999px;padding:3px 10px;font:500 13px/1.4 var(--sans)}
.sect{margin-top:28px}.sect h2{margin-bottom:10px}
.foot{display:flex;justify-content:space-between;gap:12px 24px;flex-wrap:wrap;padding:22px 0 30px;margin-top:72px;border-top:1px solid var(--line)}.foot p{margin:0;font-size:14px;color:var(--ink60)}
.sb{font:600 15px/1 var(--sans);letter-spacing:-.02em;color:var(--ink);text-decoration:none;white-space:nowrap}.sb span{font-weight:400;color:var(--ink60);margin-left:.28em}.sb i{font-style:normal}
.art{display:grid;place-items:center;min-height:260px}.art svg{width:min(220px,70%);height:auto;animation:unfold .6s var(--ease) both,breathe 6s var(--settle) .6s infinite}
.unfold{animation:unfold .6s var(--ease) both}
@keyframes unfold{from{opacity:0;transform:scale(.6)}to{opacity:1;transform:none}}
@keyframes breathe{0%,100%{transform:scale(1)}50%{transform:scale(1.02)}}
@media (prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}}
.legal{max-width:44em;padding:clamp(28px,5vw,56px) 0 0}.legal h1{font-size:clamp(32px,4.6vw,48px)}.legal h2{margin:36px 0 10px}
.legal p,.legal address{margin:0 0 14px;font-style:normal}.legal .meta{display:flex;gap:16px;flex-wrap:wrap;margin:14px 0 28px;font-size:14px;color:var(--ink60)}
`;

export type PageOpts = {
  title: string;
  page?: string;
  lang?: "en" | "de";
  index?: boolean;
  description?: string;
  canonical?: string;
  turnstile?: boolean;
  /**
   * Turnstile site key for a background check that gives the browser Cloudflare's clearance cookie
   * (pre-clearance), so the zone's bot protection doesn't answer this page's API calls with a challenge
   * the browser can't show. Stays invisible unless Cloudflare wants a click.
   */
  clearance?: string | null;
  data?: Record<string, string>;
  legal?: boolean;
  /** Extra CSS after the base styles. The dashboards' own rules live in src/ui/kit.ts. */
  css?: string;
  /** The dashboards' side bar after the mark: navigation and who is signed in. With it the page has no top bar. */
  rail?: string;
  /** Markup before everything else in the body, e.g. a skip link. */
  before?: string;
  /** Extra markup at the end of <head>, e.g. a meta refresh inside <noscript>. */
  head?: string;
  /** Reading works without JavaScript here, so the page leaves out the blanket "needs JavaScript" notice. */
  jsOptional?: boolean;
};

const STUDIO = `<a class="sb" href="https://shiftbloom.studio" aria-label="shiftbloom studio">shiftbloom<span>studio</span><i>.</i></a>`;

/** Shown only when scripts are off. The forms and buttons on these pages all run in /assets/app.js. */
const NEEDS_JS = `<noscript><p class="err nojs"><strong>This page needs JavaScript for passkeys, email codes and every button.</strong> Turn it on for this site and reload; the privacy policy, imprint and source code still open without it.</p></noscript>`;

const BRAND = `<a class="brand" href="/" aria-label="stem, shiftbloom studio">${bloomSvg({ size: 32, id: "tb" })}<span class="word">stem</span></a>`;

export function topbar(right = "") {
  return `<header class="top">${BRAND}${right}</header>`;
}

export function footer(lang: "en" | "de", legal: boolean) {
  const links = legal ? (lang === "de" ? ` · <a href="/datenschutz">Datenschutz</a> · <a href="/impressum">Impressum</a>` : ` · <a href="/privacy">Privacy</a> · <a href="/imprint">Imprint</a>`) : "";
  return `<footer class="foot"><p>${lang === "de" ? "stem ist Open Source unter der MIT-Lizenz." : "stem is open source under the MIT License."} <a href="${SOURCE_URL}">${lang === "de" ? "Zum Code" : "Read the code"}</a>${links}</p><p>${STUDIO}</p></footer>`;
}

export function page(o: PageOpts, body: string, right = "") {
  const lang = o.lang || "en";
  const data = Object.entries(o.data || {}).map(([k, v]) => ` data-${k}="${esc(v)}"`).join("");
  const content = `<main>${o.page && o.page !== "landing" && o.page !== "operator" && !o.jsOptional ? NEEDS_JS : ""}${body}${o.clearance ? `<div class="cf-turnstile" data-sitekey="${esc(o.clearance)}" data-action="clearance" data-appearance="interaction-only" data-theme="dark" data-size="flexible" style="margin-top:24px"></div>` : ""}</main>${footer(lang, !!o.legal)}`;
  return `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(o.title)}</title>${o.index ? "" : `<meta name="robots" content="noindex, nofollow">`}${o.description ? `<meta name="description" content="${esc(o.description)}">` : ""}${o.canonical ? `<link rel="canonical" href="${esc(o.canonical)}">` : ""}
<meta name="theme-color" content="${o.rail ? "#15273B" : "#222222"}"><meta name="referrer" content="strict-origin-when-cross-origin">
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/assets/fonts.css"><style>${css}${o.css || ""}</style>
${o.page ? `<script src="/assets/app.js" defer></script>` : ""}${o.turnstile || o.clearance ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>` : ""}${o.head || ""}
</head><body${o.page ? ` data-page="${esc(o.page)}"` : ""}${data}>${o.before || ""}${o.rail ? `<div class="console"><header class="rail">${BRAND}${o.rail}</header><div class="work">${content}</div></div>` : `<div class="wrap">${topbar(right)}${content}</div>`}</body></html>`;
}
