// SPDX-License-Identifier: MIT
// The page shell and small components shared by the operator dashboard and the account dashboard, as functions that
// return HTML strings. Everything uses the tokens from src/ui/layout.ts. The CSS below is only added to dashboard pages
// and has its own button class (`.ob`), so the global button rules stay as they are. No inline scripts and no style attributes.
import { esc } from "./html";
import { page } from "./layout";

export { esc };

export type Flash = { kind: "ok" | "err" | "info"; text: string };

export const kitCss = `
:root{--s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px;--s6:32px;--s7:48px;color-scheme:light}
.op-wrap{max-width:1280px;scroll-padding-top:var(--s6)}
.op{display:grid;gap:var(--s5);padding:var(--s5) 0 0}
@media(min-width:1040px){.op{grid-template-columns:216px minmax(0,1fr);gap:var(--s7);padding-top:var(--s6)}}
.skip{position:absolute;left:var(--s4);top:-60px;z-index:10;background:var(--ink);color:#fff;padding:12px 18px;border-radius:999px;font:600 14px/1 var(--sans);background-image:none}
.skip:focus{top:var(--s3)}
.op-nav{min-width:0}
.op-nav .label{display:none}
.op-nav ul{list-style:none;margin:0;padding:0 0 2px;display:flex;gap:var(--s2);overflow-x:auto;scroll-snap-type:x proximity;border-bottom:1px solid var(--line)}
.op-nav li{flex:none;scroll-snap-align:start}
.op-nav .short{display:none}
@media(max-width:519px){.op-nav ul{gap:0;justify-content:space-between}.op-nav ul a{padding:0 var(--s2)}.op-nav .long{display:none}.op-nav .short{display:inline}}
.op-nav a{display:flex;align-items:center;min-height:44px;padding:0 var(--s3);color:var(--ink);font:500 15px/1 var(--sans);border-bottom:2px solid transparent;margin-bottom:-1px;background-image:none;white-space:nowrap}
.op-nav a:hover{border-bottom-color:var(--ink40)}
.op-nav a[aria-current=page]{border-bottom-color:var(--bloom);font-weight:600}
@media(min-width:1040px){
.op-nav{position:sticky;top:var(--s5);align-self:start}
.op-nav .label{display:block;margin:0 0 var(--s3) var(--s3)}
.op-nav ul{flex-direction:column;overflow:visible;border-bottom:0;gap:2px}
.op-nav a{border-bottom:0;margin:0;border-radius:12px;border-left:0;box-shadow:inset 3px 0 0 transparent}
.op-nav a:hover{background:var(--warm)}
.op-nav a[aria-current=page]{background:var(--warm);box-shadow:inset 3px 0 0 var(--bloom)}}
.op-main{min-width:0;outline:0}
.op-head{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:var(--s4) var(--s5);margin-bottom:var(--s6)}
.op-head>div{min-width:0}
.op-head h1{font-size:clamp(30px,4vw,44px);margin-top:var(--s2)}
.op-head .sub{margin:var(--s3) 0 0;color:var(--ink60);font-size:16px;max-width:44em}
.op-head .acts{display:flex;flex-wrap:wrap;gap:var(--s2)}
.blk{margin-top:var(--s7)}
.op h2{word-spacing:.08em}
.op-main>section>h2{margin-bottom:var(--s4)}
.data.fixed{table-layout:fixed}
.data.fixed td,.data.fixed th{overflow-wrap:anywhere}
.w14{width:14%}.w18{width:18%}.w24{width:24%}.w30{width:30%}
.v{min-width:0}
.head-meta{margin-top:var(--s3);display:flex;gap:var(--s3);flex-wrap:wrap;align-items:center}
.blk>h2,.card>h2{margin-bottom:var(--s4)}
.blk>.sub{margin:calc(var(--s2) * -1) 0 var(--s4);color:var(--ink60);font-size:14px;max-width:44em}
.op h3{font:600 16px/1.3 var(--sans);margin:0 0 var(--s2)}
.crumbs ol{list-style:none;margin:0 0 var(--s4);padding:0;display:flex;flex-wrap:wrap;font-size:14px}
.crumbs li+li:before{content:"/";color:var(--ink40);margin:0 var(--s2)}
.crumbs a{display:inline-flex;align-items:center;min-height:44px;margin-block:-10px}
.crumbs [aria-current]{color:var(--ink60);display:inline-flex;align-items:center;min-height:44px;margin-block:-10px}
.card{background:var(--field);border:1px solid var(--line);border-radius:16px;padding:var(--s5)}
.card+.card{margin-top:var(--s4)}
.grid2>.card+.card{margin-top:0}
.grid2{display:grid;gap:var(--s4);align-items:start}
@media(min-width:900px){.grid2{grid-template-columns:repeat(2,minmax(0,1fr))}.grid2.wide-first{grid-template-columns:minmax(0,3fr) minmax(0,2fr)}}
/* From 1040 px the side nav takes 216 px, so the content is narrow again until 1200 px: stack. */
@media(min-width:1040px) and (max-width:1199px){.grid2,.grid2.wide-first{grid-template-columns:minmax(0,1fr)}}
.stats{display:grid;gap:var(--s4);grid-template-columns:repeat(2,minmax(0,1fr))}
@media(min-width:780px){.stats{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(min-width:1040px){.stats.n5{grid-template-columns:repeat(5,minmax(0,1fr))}}
@media(max-width:339px){.stats{grid-template-columns:1fr}}
.stat{display:block;background:var(--warm);border-radius:16px;padding:var(--s4) var(--s4) var(--s4);color:var(--ink);background-image:none;min-height:116px}
a.stat:hover{background:var(--blush)}
.stat .label{display:block}
.stat .value{display:block;font:600 34px/1.1 var(--display);letter-spacing:-.02em;font-variant-numeric:tabular-nums;margin:var(--s2) 0 var(--s1)}
.stat .delta{display:block;font:400 12px/1.4 var(--mono);color:var(--ink60)}
.tbl{border:1px solid var(--line);border-radius:16px;background:var(--field);overflow-x:auto}
.tbl:focus-visible{outline:2px solid var(--root);outline-offset:2px}
.data{width:100%;border-collapse:collapse;font-size:14px;line-height:1.45}
.data caption{text-align:left;padding:var(--s4) var(--s4) var(--s2);font:600 16px/1.3 var(--sans)}
.data caption.vh,.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap}
.data th,.data td{padding:var(--s3) var(--s4);text-align:left;vertical-align:middle;border-top:1px solid var(--line)}
.data thead th{border-top:0;font:500 11px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--ink60);background:var(--warm);white-space:nowrap}
.data tbody th{font-weight:600}
.data tbody tr:hover{background:var(--paper)}
.data .num{text-align:right;font-variant-numeric:tabular-nums}
.data .mono,.mono{font:400 12.5px/1.45 var(--mono)}
.data .act{text-align:right;white-space:nowrap}
.data .act>*{margin-left:var(--s2)}
.data tr.off{color:var(--ink60)}
.data .meta{display:block;font:400 12.5px/1.4 var(--mono);color:var(--ink60);word-break:break-all}
.data .desc{display:block;font:400 13.5px/1.45 var(--sans);color:var(--ink60);overflow-wrap:anywhere}
.data .act form.inline{display:inline-flex;vertical-align:middle}
.data a.sort{display:inline-flex;align-items:center;gap:6px;color:inherit;min-height:44px;margin-block:-14px;background-image:none}
.data a.sort:hover{color:var(--ink)}
.data th[aria-sort] a.sort{color:var(--ink)}
.data td a.row-link{display:inline-flex;align-items:center;min-height:44px;margin-block:-12px}
@media(max-width:779px){
.tbl{border:0;background:none;overflow:visible}
.data,.data tbody,.data tr{display:block}
.data thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.data caption{display:block;padding:0 0 var(--s3)}
.data tr{background:var(--field);border:1px solid var(--line);border-radius:16px;padding:var(--s2) var(--s4);margin-bottom:var(--s3)}
.data tr:hover{background:var(--field)}
.data td,.data tbody th{display:grid;grid-template-columns:minmax(6.5em,34%) minmax(0,1fr);gap:var(--s3);padding:var(--s3) 0;border-top:1px solid var(--line);min-height:44px;align-items:center;text-align:left}
.data tbody tr>:first-child{border-top:0}
.data td:before,.data tbody th:before{content:attr(data-label);font:500 11px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--ink60)}
.data td.num{text-align:left}
.data td.act{display:flex;flex-wrap:wrap;gap:var(--s2);justify-content:flex-start}
.data td.act:before{display:none}
.data .act>*{margin:0}}
.ob{appearance:none;border:0;border-radius:999px;background:var(--root);color:#fff;font:600 15px/1 var(--sans);min-height:44px;padding:0 var(--s5);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:var(--s2);text-decoration:none;white-space:nowrap;transition:background-color .24s var(--settle)}
a.ob{background-image:none;color:#fff}
.ob:hover{background:#A00D33;color:#fff}
.ob[disabled],.ob[aria-disabled=true]{opacity:.55;cursor:default}
.ob.quiet{background:transparent;color:var(--ink);box-shadow:inset 0 0 0 1px var(--ink)}
.ob.quiet:hover{background:var(--ink);color:#fff}
.ob.danger{background:var(--ink);color:#fff}
.ob.danger:hover{background:#000}
.ob.sm{padding:0 var(--s4);font-size:14px}
.ob:focus-visible,.op a:focus-visible,.op button:focus-visible,.op summary:focus-visible,dialog.confirm button:focus-visible,dialog.confirm a:focus-visible{outline:2px solid var(--root);outline-offset:2px}
.op input:focus-visible,.op select:focus-visible,.op textarea:focus-visible,dialog.confirm input:focus-visible{outline:2px solid var(--root);outline-offset:2px}
.linkbtn{min-height:44px}
.st{display:inline-flex;align-items:center;gap:6px;font:500 12px/1 var(--mono);padding:7px 11px;border-radius:999px;background:var(--warm);color:var(--ink);white-space:nowrap}
.st i{font-style:normal}
.st.live{background:var(--blush)}.st.live i{color:var(--root)}
.st.off{background:transparent;color:var(--ink60);box-shadow:inset 0 0 0 1px var(--line)}
.st.warn{background:var(--warm)}.st.warn i{color:var(--root)}
.fld{display:grid;gap:6px;min-width:0;align-content:start}
.fld>label,.fld>.lbl{font:500 14px/1.3 var(--sans)}
.fld .opt{color:var(--ink60);font-weight:400}
.fld textarea{min-height:104px;resize:vertical}
.fld .mono-in{font:400 14px/1.5 var(--mono)}
.fld select{min-height:48px}
.op input[aria-invalid=true],.op textarea[aria-invalid=true],.op select[aria-invalid=true]{border-color:var(--root);box-shadow:0 0 0 3px var(--blush)}
.field-err{color:var(--root);font-size:13px;margin:0}
.fld .small{margin:0}
.form{display:grid;gap:var(--s4);max-width:44em}
.form.wide{max-width:none}
.row2{display:grid;gap:var(--s4);align-items:start}
@media(min-width:640px){.row2{grid-template-columns:repeat(2,minmax(0,1fr))}}
.check{display:flex;gap:var(--s3);align-items:flex-start;min-height:44px;padding:var(--s2) 0}
.check input{width:20px;height:20px;margin-top:2px;flex:none}
.check label{font:400 15px/1.45 var(--sans)}
.check .small{display:block}
.actions{display:flex;flex-wrap:wrap;gap:var(--s3);align-items:center}
.flash{border-radius:12px;background:var(--warm);border-left:3px solid var(--ink);padding:var(--s3) var(--s4);margin:0 0 var(--s5);font-size:15px}
.flash.ok{border-left-color:var(--bloom)}
.flash.err{border-left-color:var(--root);background:var(--blush)}
.flash[data-error-summary]:focus{outline:2px solid var(--root);outline-offset:2px}
.flash p{margin:0}.flash ul{margin:var(--s2) 0 0;padding-left:1.2em}
.empty{border:1px dashed var(--ink40);border-radius:16px;padding:var(--s6) var(--s5);display:grid;gap:var(--s2);justify-items:start}
.empty h2{margin:0;font-size:22px}
.empty p{margin:0;color:var(--ink60);max-width:40em}
.empty .ob{margin-top:var(--s3)}
.prewrap{white-space:pre-wrap;overflow-wrap:anywhere}
.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:var(--s2) var(--s5);margin:0;align-items:baseline}
.kv dt{font:500 11px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--ink60)}
.kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
@media(max-width:519px){.kv{grid-template-columns:1fr;gap:0}.kv dd{margin-bottom:var(--s3)}}
code.id{font:400 12.5px/1.4 var(--mono);color:var(--ink60)}
.dim{color:var(--ink60)}
.secret{border:1px dashed var(--ink);background:var(--field);border-radius:16px;padding:var(--s5);margin-bottom:var(--s6)}
.secret h2{margin-bottom:var(--s2)}
.stackv>.secret{margin-bottom:0}
.secret-value.reset-code{font-size:26px;letter-spacing:.08em;text-align:center}
.secret-row{display:flex;flex-wrap:wrap;gap:var(--s3);align-items:center;margin:var(--s4) 0}
.secret-value{font:500 15px/1.5 var(--mono);user-select:all;word-break:break-all;background:var(--warm);border-radius:12px;padding:var(--s3) var(--s4);flex:1 1 20em;min-width:0}
.pager{display:flex;gap:var(--s2);align-items:center;flex-wrap:wrap;margin-top:var(--s4)}
.pager a,.pager span{display:inline-flex;align-items:center;justify-content:center;min-height:44px;min-width:44px;padding:0 var(--s4);border-radius:999px;font:500 14px/1 var(--sans);box-shadow:inset 0 0 0 1px var(--line);color:var(--ink);background-image:none}
.pager a:hover{box-shadow:inset 0 0 0 1px var(--ink)}
.pager [aria-current=page]{background:var(--ink);color:#fff;box-shadow:none}
.pager [aria-disabled=true]{color:var(--ink60);box-shadow:none}
.filters{display:flex;flex-wrap:wrap;gap:var(--s2) var(--s3);align-items:center;margin:0 0 var(--s4)}
.filters .chip{display:inline-flex;align-items:center;min-height:44px;padding:0 var(--s4);border-radius:999px;font:500 14px/1 var(--sans);box-shadow:inset 0 0 0 1px var(--line);color:var(--ink);background-image:none}
.filters .chip:hover{box-shadow:inset 0 0 0 1px var(--ink)}
.filters .chip[aria-current=true]{background:var(--ink);color:#fff;box-shadow:none}
.find{display:flex;flex-wrap:wrap;gap:var(--s3);align-items:flex-start;max-width:44em}
.find .fld{flex:1 1 18em}
.find .ob{margin-top:0}
.list{list-style:none;margin:0;padding:0}
.list li{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:var(--s2) var(--s4);padding:var(--s3) 0;border-top:1px solid var(--line);min-height:44px}
.list li:first-child{border-top:0}
.list .main{min-width:0;flex:1 1 14em}
.list .main strong{font-weight:600}
.list .meta{display:block;font:400 12.5px/1.4 var(--mono);color:var(--ink60);overflow-wrap:anywhere}
.feed{list-style:none;margin:0;padding:0}
.feed li{display:grid;grid-template-columns:8.75em minmax(0,1fr);gap:var(--s1) var(--s4);padding:var(--s3) 0;border-top:1px solid var(--line)}
.feed li:first-child{border-top:0}
.feed .what{min-width:0}
.feed .what code{display:block;font:400 12px/1.4 var(--mono);color:var(--ink60)}
@media(max-width:519px){.feed li{grid-template-columns:1fr}}
.health{list-style:none;margin:0;padding:0}
.health li{display:grid;grid-template-columns:8.5em minmax(0,1fr);gap:var(--s1) var(--s3);align-items:center;padding:var(--s3) 0;border-top:1px solid var(--line)}
.health li:first-child{border-top:0}
.health .note{font-size:14px;color:var(--ink60);grid-column:2}
.health .st{white-space:normal;line-height:1.35}
@media(max-width:519px){.health li{grid-template-columns:1fr}.health .note{grid-column:1}}
.warnbox{border-left:3px solid var(--root);background:var(--blush);border-radius:12px;padding:var(--s3) var(--s4);margin:var(--s4) 0}
.warnbox p{margin:0;font-size:15px}
.confirm-page{max-width:40em}
.confirm-form h2{margin-bottom:var(--s3)}
.confirm-form h1{font-size:clamp(26px,3.4vw,34px);margin-bottom:var(--s3)}
.confirm-form p{margin:0 0 var(--s3);max-width:40em}
.confirm-form ul{margin:0 0 var(--s4);padding-left:1.2em}
.confirm-form .form{margin-bottom:var(--s4)}
dialog.confirm{border:0;border-radius:20px;padding:var(--s5);width:min(34em,calc(100vw - 32px));background:var(--paper);color:var(--ink);box-shadow:0 24px 64px rgba(26,18,22,.28)}
dialog.confirm::backdrop{background:rgba(26,18,22,.5)}
dialog.confirm .actions{margin-top:var(--s4)}
pre.json{margin:0;font:400 12.5px/1.55 var(--mono);background:var(--warm);border-radius:12px;padding:var(--s4);overflow-x:auto;max-height:18em}
.pillrow{display:flex;gap:var(--s2);flex-wrap:wrap;align-items:center}
.inline{display:flex;gap:var(--s2);align-items:center;flex-wrap:wrap;margin:0}
.inline select{width:auto;min-width:8.5em}
.cols{display:grid;gap:var(--s4);align-items:start}
@media(min-width:900px){.cols{grid-template-columns:minmax(0,3fr) minmax(0,2fr)}}
.stackv{display:grid;gap:var(--s4)}
.stackv>.card+.card{margin-top:0}
.chk-list{display:grid;gap:0}
.op details summary{cursor:pointer;min-height:44px;display:flex;align-items:center}
.op h3.mt{margin-top:var(--s5)}
.op .mt{margin-top:var(--s4)}
fieldset.fld{border:0;padding:0;margin:0}
fieldset.fld legend{padding:0;margin-bottom:var(--s2)}
`;

const dateFmt = (ms: number) => new Date(ms).toISOString().slice(0, 16).replace("T", " ");

const toMs = (v: unknown): number | null => {
  if (v === null || v === undefined || v === "") return null;
  const n = v instanceof Date ? v.getTime() : typeof v === "number" ? v : Date.parse(String(v));
  return Number.isFinite(n) ? n : null;
};

/** "3 min ago", for a tooltip. The page itself shows the absolute time. */
export function ago(ms: number, now = Date.now()): string {
  const s = Math.round((now - ms) / 1000);
  const abs = Math.abs(s);
  const [n, unit] = abs < 90 ? [abs, "s"] : abs < 5400 ? [Math.round(abs / 60), "min"] : abs < 129_600 ? [Math.round(abs / 3600), "h"] : [Math.round(abs / 86_400), "days"];
  return s >= 0 ? `${n} ${unit} ago` : `in ${n} ${unit}`;
}

/** An absolute UTC time, `2026-12-08 14:05`, as a <time> element. */
export function when(v: unknown, now = Date.now()): string {
  const ms = toMs(v);
  if (ms === null) return `<span class="dim">—</span>`;
  return `<time class="mono" datetime="${new Date(ms).toISOString()}" title="${esc(ago(ms, now))} · UTC">${dateFmt(ms)}</time>`;
}

/** A date only, `2026-12-08`. */
export function day(v: unknown): string {
  const ms = toMs(v);
  return ms === null ? `<span class="dim">—</span>` : `<time class="mono" datetime="${new Date(ms).toISOString()}">${dateFmt(ms).slice(0, 10)}</time>`;
}

/** An id, shortened for lists. The full value is in the tooltip. */
export const idCode = (id: string, n = 8) => `<code class="id" title="${esc(id)}">${esc(id.length > n ? `${id.slice(0, n)}…` : id)}</code>`;

/** A status with a glyph and a word, so colour never carries the meaning alone. */
export function status(kind: "ok" | "live" | "off" | "warn", text: string) {
  const glyph = kind === "off" ? "○" : kind === "warn" ? "◐" : "●";
  return `<span class="st ${kind}"><i aria-hidden="true">${glyph}</i>${esc(text)}</span>`;
}

export const count = (n: number) => new Intl.NumberFormat("en-US").format(n).replace(/,/g, "\u202f");
export const plural = (n: number, one: string, many = `${one}s`) => `${count(n)} ${n === 1 ? one : many}`;

export function flash(f: Flash | null | undefined, extra = "") {
  if (!f) return "";
  return `<div class="flash ${f.kind}" role="${f.kind === "err" ? "alert" : "status"}"><p>${esc(f.text)}</p>${extra}</div>`;
}

export type FieldError = { field: string; message: string };

/** The summary above a form that failed: links to the first bad fields. */
export function errorSummary(errors: FieldError[]) {
  if (!errors.length) return "";
  return `<div class="flash err" role="alert" tabindex="-1" data-error-summary><p>${errors.length === 1 ? "One thing needs another look:" : "A few things need another look:"}</p><ul>${errors.map((e) => `<li><a href="#f-${esc(e.field)}">${esc(e.message)}</a></li>`).join("")}</ul></div>`;
}

export type FieldOpts = {
  name: string;
  label: string;
  value?: string;
  type?: string;
  hint?: string;
  error?: string;
  optional?: boolean;
  required?: boolean;
  placeholder?: string;
  autocomplete?: string;
  textarea?: number;
  mono?: boolean;
  maxlength?: number;
  inputmode?: string;
  select?: { value: string; label: string }[];
};

/** A labelled control with its hint and error wired up through aria-describedby. */
export function field(o: FieldOpts) {
  const id = `f-${o.name}`;
  const described = [o.hint ? `${id}-hint` : "", o.error ? `${id}-err` : ""].filter(Boolean).join(" ");
  const attrs = `id="${id}" name="${esc(o.name)}"${o.error ? ` aria-invalid="true"` : ""}${described ? ` aria-describedby="${described}"` : ""}${o.required ? " required" : ""}${o.maxlength ? ` maxlength="${o.maxlength}"` : ""}`;
  const cls = o.mono ? ` class="mono-in"` : "";
  let control: string;
  if (o.select) control = `<select ${attrs}>${o.select.map((s) => `<option value="${esc(s.value)}"${s.value === (o.value ?? "") ? " selected" : ""}>${esc(s.label)}</option>`).join("")}</select>`;
  else if (o.textarea) control = `<textarea ${attrs}${cls} rows="${o.textarea}" spellcheck="false" autocapitalize="off">${esc(o.value ?? "")}</textarea>`;
  else control = `<input ${attrs}${cls} type="${o.type || "text"}" value="${esc(o.value ?? "")}"${o.placeholder ? ` placeholder="${esc(o.placeholder)}"` : ""}${o.autocomplete ? ` autocomplete="${o.autocomplete}"` : ` autocomplete="off"`}${o.inputmode ? ` inputmode="${o.inputmode}"` : ""}>`;
  return `<div class="fld"><label for="${id}">${esc(o.label)}${o.optional ? ` <span class="opt">(optional)</span>` : ""}</label>${control}${o.hint ? `<p class="small" id="${id}-hint">${esc(o.hint)}</p>` : ""}${o.error ? `<p class="field-err" id="${id}-err">${esc(o.error)}</p>` : ""}</div>`;
}

export const hidden = (name: string, value: string) => `<input type="hidden" name="${esc(name)}" value="${esc(value)}">`;

export function crumbs(items: { href?: string; label: string }[]) {
  return `<nav class="crumbs" aria-label="Breadcrumb"><ol>${items.map((i, n) => (i.href && n < items.length - 1 ? `<li><a href="${esc(i.href)}">${esc(i.label)}</a></li>` : `<li><span aria-current="page">${esc(i.label)}</span></li>`)).join("")}</ol></nav>`;
}

/** The top of every page: one h1, a line of context, and the page's actions on the right. */
export function head(o: { eyebrow: string; title: string; sub?: string; meta?: string; acts?: string }) {
  return `<header class="op-head"><div><span class="label">${esc(o.eyebrow)}</span><h1>${esc(o.title)}</h1>${o.sub ? `<p class="sub">${esc(o.sub)}</p>` : ""}${o.meta ? `<div class="head-meta">${o.meta}</div>` : ""}</div>${o.acts ? `<div class="acts">${o.acts}</div>` : ""}</header>`;
}

export function stat(o: { label: string; value: string; delta?: string; href?: string; title?: string }) {
  const inner = `<span class="label">${esc(o.label)}</span><span class="value">${esc(o.value)}</span>${o.delta ? `<span class="delta">${esc(o.delta)}</span>` : ""}`;
  const t = o.title ? ` title="${esc(o.title)}"` : "";
  return o.href ? `<a class="stat" href="${esc(o.href)}"${t}>${inner}</a>` : `<div class="stat"${t}>${inner}</div>`;
}

export type Col = { label: string; cls?: string; w?: 14 | 18 | 24 | 30; sort?: { href: string; dir: "ascending" | "descending" | null }; hidden?: boolean };

/** A data table: caption, column headers (sortable ones are links), and rows built with row()/cell(). Becomes cards on small screens. */
export function table(o: { caption: string; cols: Col[]; rows: string[]; hideCaption?: boolean; fixed?: boolean }) {
  const th = (c: Col) =>
    `<th scope="col"${c.cls || c.w ? ` class="${[c.cls, c.w ? `w${c.w}` : ""].filter(Boolean).join(" ")}"` : ""}${c.sort ? ` aria-sort="${c.sort.dir ?? "none"}"` : ""}>${c.hidden ? `<span class="vh">${esc(c.label)}</span>` : c.sort ? `<a class="sort" href="${esc(c.sort.href)}">${esc(c.label)}<span aria-hidden="true">${c.sort.dir === "ascending" ? "▲" : c.sort.dir === "descending" ? "▼" : ""}</span></a>` : esc(c.label)}</th>`;
  return `<div class="tbl" tabindex="0" role="region" aria-label="${esc(o.caption)}"><table class="data${o.fixed ? " fixed" : ""}"><caption${o.hideCaption === false ? "" : ` class="vh"`}>${esc(o.caption)}</caption><thead><tr>${o.cols.map(th).join("")}</tr></thead><tbody>${o.rows.join("")}</tbody></table></div>`;
}

/** The first cell of a row is its header: it names the row for screen readers. */
export const row = (cells: string[], cls = "") => `<tr${cls ? ` class="${cls}"` : ""}>${cells.join("")}</tr>`;
export const rowHead = (label: string, html: string) => `<th scope="row" data-label="${esc(label)}"><div class="v">${html}</div></th>`;
export const cell = (label: string, html: string, cls = "") => `<td data-label="${esc(label)}"${cls ? ` class="${cls}"` : ""}>${cls === "act" ? html : `<div class="v">${html}</div>`}</td>`;

export function empty(title: string, text: string, action = "") {
  return `<div class="empty"><h2>${esc(title)}</h2><p>${esc(text)}</p>${action}</div>`;
}

export function kv(pairs: [string, string][]) {
  return `<dl class="kv">${pairs.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join("")}</dl>`;
}

/** Newer/older links, or numbered pages. A missing link shows as a disabled one so nothing shifts. */
export function pager(o: { newer?: string | null; older?: string | null } | { page: number; pages: number; href: (n: number) => string }) {
  if ("page" in o) {
    if (o.pages <= 1) return "";
    const links: string[] = [];
    const near = new Set([1, o.pages, o.page - 1, o.page, o.page + 1]);
    let last = 0;
    for (let n = 1; n <= o.pages; n++) {
      if (!near.has(n)) continue;
      if (n - last > 1) links.push(`<span aria-hidden="true">…</span>`);
      links.push(n === o.page ? `<a href="${esc(o.href(n))}" aria-current="page" aria-label="Page ${n}, current">${n}</a>` : `<a href="${esc(o.href(n))}" aria-label="Page ${n}">${n}</a>`);
      last = n;
    }
    return `<nav class="pager" aria-label="Pages">${o.page > 1 ? `<a href="${esc(o.href(o.page - 1))}">‹ Previous</a>` : `<span aria-disabled="true">‹ Previous</span>`}${links.join("")}${o.page < o.pages ? `<a href="${esc(o.href(o.page + 1))}">Next ›</a>` : `<span aria-disabled="true">Next ›</span>`}</nav>`;
  }
  if (!o.newer && !o.older) return "";
  return `<nav class="pager" aria-label="Pages">${o.newer ? `<a href="${esc(o.newer)}">‹ Newer</a>` : `<span aria-disabled="true">‹ Newer</span>`}${o.older ? `<a href="${esc(o.older)}">Older ›</a>` : `<span aria-disabled="true">Older ›</span>`}</nav>`;
}

/**
 * The confirm step as a form. On its own page it works without JavaScript; with JavaScript the same markup,
 * delivered in a <template>, opens in a <dialog> instead (src/client/app.ts). Cancel comes first.
 */
export function confirmForm(o: { action: string; csrf: string; title: string; body: string; confirmLabel: string; cancelHref: string; cancelLabel?: string; extra?: string; busyLabel?: string }) {
  return `<form class="confirm-form" method="post" action="${esc(o.action)}">${hidden("_csrf", o.csrf)}<h2>${esc(o.title)}</h2>${o.body}${o.extra || ""}<div class="actions"><a class="ob quiet" href="${esc(o.cancelHref)}" data-cancel>${esc(o.cancelLabel || "Cancel")}</a><button class="ob danger" type="submit"${o.busyLabel ? ` data-busy="${esc(o.busyLabel)}"` : ""}>${esc(o.confirmLabel)}</button></div></form>`;
}

/** The row button for a destructive action: a link to the confirm page, upgraded to a dialog with JS. */
export function confirmLink(o: { id: string; href: string; label: string; form: string; cls?: string; aria?: string }) {
  return `<a class="ob quiet sm${o.cls ? ` ${o.cls}` : ""}" href="${esc(o.href)}" data-confirm="${esc(o.id)}"${o.aria ? ` aria-label="${esc(o.aria)}"` : ""}>${esc(o.label)}</a><template id="${esc(o.id)}">${o.form}</template>`;
}

/** A secret, shown once. The copy button appears with JavaScript; without it the text is selectable. */
export function secretBlock(o: { secret: string; title?: string; note?: string }) {
  return `<section class="secret" aria-labelledby="secret-h"><h2 id="secret-h">${esc(o.title || "Client secret")}</h2><p class="small">Shown once. stem keeps only a hash, so nobody can show it again. ${esc(o.note || "Store it in the app's secret settings now.")}</p><div class="secret-row"><code class="secret-value" id="secret-value">${esc(o.secret)}</code><button class="ob sm" type="button" data-copy="secret-value" hidden>Copy</button></div><p class="small" data-copied hidden role="status">Copied.</p></section>`;
}

export type NavItem = { key: string; href: string; label: string; short: string };

export type ShellOpts = {
  /** The browser tab's title, complete. */
  title: string;
  nav: { items: NavItem[]; current: string; /** The nav's accessible name. */ label: string; /** The small label above it on wide screens. */ heading: string };
  /** The top bar's right side. */
  right: string;
  legal: boolean;
  /** `data-page` of the body: which part of /assets/app.js runs. */
  script: string;
  flash?: Flash | null;
  body: string;
  /** More CSS after the kit's. */
  css?: string;
  /** Turnstile site key for the background clearance check. */
  clearance?: string | null;
  /** Reading works without JavaScript, so the page doesn't carry the blanket "needs JavaScript" notice. */
  jsOptional?: boolean;
  /** Markup for the document head, e.g. a meta refresh inside <noscript>. */
  head?: string;
  /** `data-` attributes on the body, for the page's script. */
  data?: Record<string, string>;
};

/** The dashboard shell: skip link, navigation, main column. Used by the operator pages and the account pages. */
export function shell(o: ShellOpts) {
  const nav = `<nav class="op-nav" aria-label="${esc(o.nav.label)}"><p class="label">${esc(o.nav.heading)}</p><ul>${o.nav.items.map((i) => `<li><a href="${esc(i.href)}"${i.key === o.nav.current ? ` aria-current="page"` : ""}><span class="long">${esc(i.label)}</span><span class="short">${esc(i.short)}</span></a></li>`).join("")}</ul></nav>`;
  return page(
    { title: o.title, page: o.script, legal: o.legal, css: kitCss + (o.css || ""), wrapClass: "op-wrap", before: `<a class="skip" href="#main">Skip to content</a>`, clearance: o.clearance, jsOptional: o.jsOptional, head: o.head, data: o.data },
    `<div class="op">${nav}<div class="op-main" id="main" tabindex="-1">${flash(o.flash)}${o.body}</div></div>`,
    o.right,
  );
}
