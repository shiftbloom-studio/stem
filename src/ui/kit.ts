// SPDX-License-Identifier: MIT
// The page shell and small components shared by the operator dashboard and the account dashboard, as functions that
// return HTML strings. Everything uses the tokens from src/ui/layout.ts. The CSS below is only added to dashboard pages
// and has its own button class (`.ob`), so the global button rules stay as they are. No inline scripts and no style attributes.
import { esc } from "./html";
import { page } from "./layout";

export { esc };

export type Flash = { kind: "ok" | "err" | "info"; text: string };

export const kitCss = `
:root{--s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px;--s6:32px;--s7:48px;color-scheme:dark}
.skip{position:absolute;left:var(--s4);top:-60px;z-index:10;background:var(--acc);color:var(--on-acc);padding:12px 18px;border-radius:10px;font:600 14px/1 var(--sans);text-decoration:none}
.skip:focus{top:var(--s3)}
/* Blocks with their own values: the side bar, and the deep blue for the one thing on a page that matters most. */
.rail,.ask,.asking-box,.summary-box,.idbox,.secret{--ink:#FFFFFF;--ink60:#D3DFF0;--ink40:rgba(255,255,255,.42);--line:rgba(255,255,255,.22);--edge:#BBCDE5;--focus:#BBCDE5;--btn:#BBCDE5;--btn-hover:#D3DFF0;--btn-active:#A9BEDB;--btn-ink:#222222;--btn-edge:#BBCDE5;--warm:#28496A;--field:#152C42;color:var(--ink)}
body{background:var(--rail)}
.console{min-height:100vh;display:flex;flex-direction:column}
.rail{--ink60:#B3C2D6;--line:#2F4257;background:var(--rail);display:grid;grid-template:"mark where me" auto "nav nav nav" auto/auto auto minmax(0,1fr);align-items:center;padding:10px 10px 0}
.rail .brand{grid-area:mark;min-height:44px;padding:0 var(--s2)}
.op-nav{grid-area:nav;min-width:0}
.op-nav ul{list-style:none;margin:0;padding:2px 0 0;display:flex;gap:2px;overflow-x:auto;scroll-snap-type:x proximity}
.op-nav li{flex:none;scroll-snap-align:start}
.op-nav .short{display:none}
@media(max-width:519px){.op-nav .long{display:none}.op-nav .short{display:inline}}
.op-nav a{position:relative;display:flex;align-items:center;justify-content:space-between;gap:var(--s2);min-height:44px;padding:0 var(--s3);border-radius:8px;color:var(--ink60);font:500 15px/1.2 var(--sans);text-decoration:none;white-space:nowrap;transition:color .16s var(--settle)}
@media(max-width:519px){.op-nav a{padding:0 10px}}
.op-nav a:hover{color:var(--ink)}
.op-nav a[aria-current=page]{color:var(--ink);font-weight:600}
/* The stem: one fine line along the areas, and a leaf of light blue where you are. Under the tabs on narrow screens. */
.op-nav a[aria-current=page]::after{content:"";position:absolute;left:var(--s3);right:var(--s3);bottom:0;height:3px;border-radius:3px 3px 0 0;background:var(--acc)}
.op-nav a:focus-visible{outline-offset:-3px}
.op-nav .tag{min-width:22px;padding:0 6px;border-radius:11px;background:var(--acc);color:var(--on-acc);font:600 13px/22px var(--sans);text-align:center}
.where{grid-area:where;padding-left:var(--s1);font:500 15px/1 var(--sans);color:var(--ink60)}
.me{grid-area:me;min-width:0;justify-self:end;display:flex;gap:var(--s3);align-items:center;max-width:100%;padding:0 var(--s2) 0 var(--s4);font-size:14px;line-height:1.4;color:var(--ink60)}
.me span{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.me b,.me .av{display:none}
.me a{display:inline-flex;align-items:center;min-height:44px;color:var(--ink)}
/* The sheet: everything a page holds lies on one surface, a shade above the ground the side bar stands on. */
.work{flex:1;display:flex;flex-direction:column;min-width:0;background:var(--paper);border-radius:16px 16px 0 0;box-shadow:inset 0 0 0 1px var(--hair);padding:26px clamp(18px,4vw,40px) 0}
.work>main,.work>.foot{width:100%;max-width:1120px;margin-inline:auto}
@media(min-width:1040px){
.console{display:grid;grid-template-columns:248px minmax(0,1fr)}
.rail{position:sticky;top:0;align-self:start;height:100vh;overflow-y:auto;display:flex;flex-direction:column;align-items:stretch;gap:0;padding:24px var(--s4) 20px 20px}
.rail .brand{padding:0 6px;margin-bottom:26px}
.op-nav ul{position:relative;flex-direction:column;gap:1px;overflow:visible;padding:0}
.op-nav ul::before{content:"";position:absolute;left:7px;top:4px;bottom:4px;width:1px;background:var(--line)}
.op-nav a{min-height:38px;padding:0 10px 0 24px}
.op-nav a[aria-current=page]::after{left:6px;right:auto;top:50%;bottom:auto;width:3px;height:20px;margin-top:-10px;border-radius:3px}
.where{margin:0;padding:0 6px 14px;font-size:13px}
.me{display:grid;grid-template-columns:auto minmax(0,1fr);gap:1px 11px;align-items:center;margin-top:auto;padding:var(--s4) 6px 0;border-top:1px solid var(--line);justify-self:auto}
.me .av{grid-row:span 2;display:grid;place-items:center;width:34px;height:34px;border-radius:50%;background:var(--deep-hover);color:var(--acc);font:600 14px/1 var(--sans);font-style:normal;text-transform:uppercase}
.me span,.me b{display:block;grid-column:2;white-space:normal;overflow-wrap:anywhere}
.me b{color:var(--ink);font-size:14.5px;font-weight:600}
.me span{font-size:13px}
.me a{grid-column:2;min-height:0;font-size:13px;justify-self:start}
.work{margin:10px 10px 10px 0;border-radius:14px;min-height:calc(100vh - 20px);padding:38px clamp(28px,3.4vw,52px) 0}}
.op{min-width:0;outline:0}
.op-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px var(--s6);margin-bottom:28px}
.op-head>div{min-width:0}
.op-head h1{font-size:clamp(30px,3.1vw,42px);line-height:1.08;overflow-wrap:anywhere}
.op-head .kind{margin:0 0 6px;color:var(--ink60);font-size:15px;line-height:1.4}
.op-head .sub{margin:6px 0 0;color:var(--ink60);font-size:16px;line-height:1.5;max-width:44em}
.op-head .acts{display:flex;flex-wrap:wrap;gap:var(--s2)}
.blk{margin-top:var(--s7)}
.op>section>h2{margin-bottom:var(--s4)}
.data.fixed{table-layout:fixed}
.data.fixed td,.data.fixed th{overflow-wrap:anywhere}
.w14{width:14%}.w18{width:18%}.w24{width:24%}.w30{width:30%}
.v{min-width:0}
.head-meta{margin-top:10px;display:flex;gap:var(--s2) var(--s3);flex-wrap:wrap;align-items:center}
.blk>h2,.card>h2{margin-bottom:var(--s4)}
.card>.small+form{margin-top:var(--s4)}
.blk>.sub{margin:calc(var(--s2) * -1) 0 var(--s4);color:var(--ink60);font-size:15px;max-width:44em}
.op .small,dialog.confirm .small{font-size:14px;line-height:1.5}
.op>.actions{margin:0 0 var(--s5)}
.op h3{font:600 16px/1.3 var(--sans);margin:0 0 var(--s2)}
.crumbs ol{list-style:none;margin:0 0 var(--s3);padding:0;display:flex;flex-wrap:wrap;font-size:15px}
.crumbs li+li:before{content:"/";color:var(--ink40);margin:0 var(--s2)}
.crumbs a{display:inline-flex;align-items:center;min-height:44px;margin-block:-10px}
.crumbs [aria-current]{color:var(--ink60);display:inline-flex;align-items:center;min-height:44px;margin-block:-10px}
/* A part of a page: what it is on the left, what it holds on the right. */
.part{display:grid;gap:var(--s4) var(--s7);border-top:1px solid var(--line);padding-top:var(--s5)}
@media(min-width:780px){.part{grid-template-columns:minmax(0,1fr) minmax(0,1.6fr);align-items:start}}
.part .hint{margin-top:6px}
.part-b{min-width:0}
.part-b>.list:first-child>li:first-child{padding-top:0}
.stackv>.part+.part,.stackv>*+.part{margin-top:var(--s5)}
.card{background:var(--warm);border-radius:12px;padding:22px var(--s5) var(--s5);box-shadow:inset 0 0 0 1px var(--hair)}
.card+.card{margin-top:var(--s4)}
.grid2>.card+.card{margin-top:0}
.grid2{display:grid;gap:var(--s4);align-items:start}
@media(min-width:900px){.grid2{grid-template-columns:repeat(2,minmax(0,1fr))}.grid2.wide-first{grid-template-columns:minmax(0,3fr) minmax(0,2fr)}}
/* From 1040 px the side bar takes 248 px, so the content is narrow again until 1200 px: stack. */
@media(min-width:1040px) and (max-width:1199px){.grid2,.grid2.wide-first{grid-template-columns:minmax(0,1fr)}}
/* The counts: one band of deep blue, cut by fine lines. A zero steps back, so the numbers that say something stand out. */
.stats{--cell:var(--deep);--cell-up:var(--deep-hover);--rule:var(--deep-line);--word:var(--on-deep);--nil:var(--deep-dim);display:grid;gap:1px;grid-template-columns:repeat(2,minmax(0,1fr));background:var(--rule);border:1px solid var(--rule);border-radius:12px;overflow:hidden}
/* Under something that waits for the person the band takes the grey of a card: one block of blue on a page. */
.ask~section>.stats{--cell:var(--warm);--cell-up:var(--tint);--rule:var(--warm-line);--word:var(--ink60);--nil:var(--ink60)}
@media(max-width:779px){.stat:last-child:nth-child(odd){grid-column:1/-1}}
@media(min-width:780px){.stats{grid-template-columns:repeat(3,minmax(0,1fr))}.stats.n4{grid-template-columns:repeat(4,minmax(0,1fr))}}
@media(min-width:780px) and (max-width:1039px){.stats.n5{grid-template-columns:repeat(6,minmax(0,1fr))}.stats.n5 .stat{grid-column:span 2}.stats.n5 .stat:nth-child(n+4){grid-column:span 3}}
@media(min-width:1040px){.stats.n5{grid-template-columns:repeat(5,minmax(0,1fr))}}
.stat{display:flex;flex-direction:column;padding:15px 18px 16px;background:var(--cell);color:#FFFFFF;text-decoration:none;transition:background-color .2s var(--settle)}
@media(min-width:780px){.stat{padding:17px 20px 18px}}
a.stat:hover{background:var(--cell-up)}
a.stat:focus-visible{outline-offset:-3px}
.stat .name{font-size:14.5px;font-weight:500;line-height:1.35;color:var(--word);transition:color .2s var(--settle)}
.stat .value{margin:12px 0 2px;font:600 clamp(34px,3.3vw,42px)/1.05 var(--display);letter-spacing:-.01em;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.stat.zero .value{color:var(--nil)}
.stat .delta{font-size:13.5px;line-height:1.4;color:var(--word)}
a.stat:hover .name{color:#FFFFFF}
.tbl{overflow-x:auto}
.tbl:focus-visible{outline:3px solid var(--focus);outline-offset:3px}
.data{width:100%;border-collapse:collapse;font-size:15px;line-height:1.45}
.data caption{text-align:left;padding:0 0 var(--s3);font:600 22px/1.2 var(--display);letter-spacing:-.01em}
.data caption.vh,.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap;padding:0}
.data th,.data td{padding:var(--s3) 20px var(--s3) 0;text-align:left;vertical-align:middle;border-bottom:1px solid var(--line)}
.data th:last-child,.data td:last-child{padding-right:0}
.data thead th{padding-block:0 9px;border-bottom:1.5px solid var(--edge);font:500 14px/1.4 var(--sans);color:var(--ink);white-space:nowrap}
.data tbody th{font-weight:600}
.data .num{text-align:right;font-variant-numeric:tabular-nums}
.data .mono,.mono{font:400 13px/1.45 var(--mono)}
time.mono,.data time.mono{font:inherit;font-variant-numeric:tabular-nums}
.data .act{text-align:right;white-space:nowrap}
.data .act>*{margin-left:var(--s2)}
.data tr.off{color:var(--ink60)}
.data .meta{display:block;font-size:14px;line-height:1.4;font-weight:400;color:var(--ink60);overflow-wrap:anywhere}
.data .desc{display:block;font-size:14px;line-height:1.45;font-weight:400;color:var(--ink60);overflow-wrap:anywhere}
.data .act form.inline{display:inline-flex;vertical-align:middle}
.data a.sort{display:inline-flex;align-items:center;gap:6px;min-height:44px;margin-block:-14px;text-decoration:none}
.data a.sort:hover,.data th[aria-sort=ascending] a.sort,.data th[aria-sort=descending] a.sort{text-decoration:underline;text-underline-offset:4px}
.data td a.row-link{display:inline-flex;align-items:center;min-height:44px;margin-block:-12px}
@media(max-width:779px){
.tbl{overflow:visible}
.data,.data tbody,.data tr{display:block}
.data thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.data caption{display:block;padding:0 0 var(--s3)}
.data tr{border-top:1.5px solid var(--edge);padding:var(--s1) 0 var(--s5)}
.data td,.data tbody th{display:grid;grid-template-columns:minmax(6.5em,34%) minmax(0,1fr);gap:var(--s3);padding:10px 0;min-height:44px;align-items:center;text-align:left}
.data tbody tr>:last-child{border-bottom:0}
.data td:before,.data tbody th:before{content:attr(data-label);font:400 14px/1.4 var(--sans);color:var(--ink60)}
.data td.num{text-align:left}
.data td.act{display:flex;flex-wrap:wrap;gap:var(--s2);justify-content:flex-start}
.data td.act:before{display:none}
.data .act>*{margin:0}}
.ob{appearance:none;border:0;border-radius:10px;background:var(--btn);color:var(--btn-ink,#fff);box-shadow:inset 0 0 0 1px var(--btn-edge);font:600 15px/1.1 var(--sans);min-height:44px;padding:0 22px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:var(--s2);text-decoration:none;white-space:nowrap;transition:background-color .2s var(--settle),box-shadow .2s var(--settle)}
.ob:hover{background:var(--btn-hover)}
.ob[disabled],.ob[aria-disabled=true]{opacity:.55;cursor:default}
.ob.quiet{background:rgba(187,205,229,.05);color:var(--ink);box-shadow:inset 0 0 0 1px var(--edge)}
.ob.quiet:hover{background:rgba(187,205,229,.1);box-shadow:inset 0 0 0 1px var(--ink60)}
.ob.go{background:var(--acc);color:var(--on-acc);box-shadow:none}
.ob.go:hover{background:var(--acc-hover)}
.ob.danger{background:var(--bad-btn);color:#fff;box-shadow:inset 0 0 0 1px #E0486B}
.ob.danger:hover{background:var(--bad-hover)}
.ob.sm{padding:0 17px;font-size:14.5px}
@media(min-width:780px){.ob.sm{min-height:40px}}
.ob:focus-visible,.console a:focus-visible,.console button:focus-visible,.console summary:focus-visible,dialog.confirm button:focus-visible,dialog.confirm a:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.op input:focus-visible,.op select:focus-visible,.op textarea:focus-visible,dialog.confirm input:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.linkbtn{min-height:44px}
.st{display:inline-flex;align-items:center;gap:6px;font:500 14px/1 var(--sans);padding:6px 11px;border-radius:999px;background:var(--tint);color:var(--ink);white-space:nowrap}
.st i{font-style:normal;font-size:12px}
.st.ok i,.st.live i{color:var(--act)}
.st.off{background:transparent;color:var(--ink60);box-shadow:inset 0 0 0 1px var(--edge)}
.st.warn{background:var(--acc);color:var(--on-acc)}
.fld{display:grid;gap:6px;min-width:0;align-content:start}
.fld>label,.fld>.lbl{font:500 15px/1.3 var(--sans)}
.fld .opt{color:var(--ink60);font-weight:400}
.fld textarea{min-height:104px;resize:vertical}
.fld .mono-in{font:400 14px/1.5 var(--mono)}
.fld input,.fld select{min-height:46px}
.op input[aria-invalid=true],.op textarea[aria-invalid=true],.op select[aria-invalid=true]{border-color:var(--bad);box-shadow:0 0 0 3px var(--bad-bg)}
.field-err{color:var(--bad);font-size:14px;margin:0}
.fld .small{margin:0}
.form{display:grid;gap:var(--s4);max-width:44em}
.form.wide{max-width:none}
.form.line{max-width:none}
@media(min-width:520px){.form.line{grid-template-columns:minmax(0,1fr) auto;align-items:end;gap:var(--s3)}.form.line .ob{min-height:48px}.form.line>.small{grid-column:1/-1}}
.row2{display:grid;gap:var(--s4);align-items:start}
@media(min-width:640px){.row2{grid-template-columns:repeat(2,minmax(0,1fr))}}
.check{display:flex;gap:var(--s3);align-items:flex-start;min-height:44px;padding:var(--s2) 0}
.check input{width:20px;height:20px;min-height:0;margin-top:2px;flex:none}
.check label{font:400 16px/1.45 var(--sans)}
.check .small{display:block}
.op form>.check+.actions{margin-top:var(--s3)}
.actions{display:flex;flex-wrap:wrap;gap:var(--s3);align-items:center}
.flash{border-radius:10px;background:var(--warm);padding:var(--s3) 18px;margin:0 0 var(--s5);font-size:16px;line-height:1.5}
.flash.ok{background:var(--tint)}
.flash.err{background:var(--bad-bg)}
.flash[data-error-summary]:focus{outline:3px solid var(--bad);outline-offset:2px}
.flash p{margin:0}.flash ul{margin:var(--s2) 0 0;padding-left:1.2em}
.empty{background:var(--warm);border-radius:12px;padding:var(--s5) var(--s5) 28px;display:grid;gap:6px;justify-items:start;box-shadow:inset 0 0 0 1px var(--hair)}
.empty h2{margin:0}
.empty p{margin:0;color:var(--ink60);max-width:42em}
.empty .ob{margin-top:var(--s3)}
.prewrap{white-space:pre-wrap;overflow-wrap:anywhere}
.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:0 var(--s6);margin:0;align-items:baseline}
.kv dt{font-size:15px;color:var(--ink60);padding:10px 0}
.kv dd{margin:0;min-width:0;overflow-wrap:anywhere;padding:10px 0}
@media(max-width:519px){.kv{grid-template-columns:1fr}.kv dt{padding:0}.kv dd{padding:0 0 var(--s4)}}
code.id{font:400 13px/1.4 var(--mono);color:var(--ink60)}
.dim{color:var(--ink60)}
.secret,.ask,.asking-box,.summary-box,.idbox{background:var(--deep);border-radius:12px;box-shadow:inset 0 0 0 1px var(--deep-edge)}
.ask,.asking-box{box-shadow:inset 0 0 0 1px var(--ask-edge)}
.secret{padding:var(--s5) clamp(20px,3vw,30px) 28px;margin-bottom:var(--s6)}
.secret h2,.ask h2{margin-bottom:6px;color:var(--acc)}
.stackv>.secret{margin-bottom:0}
.secret-value.reset-code{font-size:26px;letter-spacing:.08em;text-align:center}
.secret-row{display:flex;flex-wrap:wrap;gap:var(--s3);align-items:center;margin:var(--s4) 0 0}
.secret-value{font:500 15px/1.5 var(--mono);user-select:all;word-break:break-all;background:var(--field);border-radius:6px;padding:var(--s3) var(--s4);flex:1 1 20em;min-width:0}
.ask{padding:var(--s5) clamp(20px,3vw,30px) 28px}
.ask>p{margin:0;color:var(--ink60);max-width:44em}
.ask .health{margin-top:var(--s3)}
.pager{display:flex;gap:var(--s2);align-items:center;flex-wrap:wrap;margin-top:var(--s4)}
.pager a,.pager span{display:inline-flex;align-items:center;justify-content:center;min-height:44px;min-width:44px;padding:0 var(--s4);border-radius:10px;font:500 15px/1 var(--sans);box-shadow:inset 0 0 0 1px var(--edge);color:var(--ink);text-decoration:none}
.pager a:hover{box-shadow:inset 0 0 0 1.5px var(--ink)}
.pager [aria-current=page]{background:var(--tint);color:var(--ink);box-shadow:inset 0 0 0 1.5px var(--acc)}
.pager [aria-disabled=true]{color:var(--ink60);box-shadow:none}
.filters{display:flex;flex-wrap:wrap;gap:var(--s2) var(--s3);align-items:center;margin:0 0 var(--s4)}
.filters .chip{display:inline-flex;align-items:center;min-height:44px;padding:0 var(--s4);border-radius:999px;font:500 15px/1 var(--sans);box-shadow:inset 0 0 0 1px var(--edge);color:var(--ink);text-decoration:none}
.filters .chip:hover{box-shadow:inset 0 0 0 1.5px var(--ink)}
.filters .chip[aria-current=true]{background:var(--tint);color:var(--ink);box-shadow:inset 0 0 0 1.5px var(--acc)}
.find{display:flex;flex-wrap:wrap;gap:var(--s3);align-items:flex-start;max-width:44em}
.find .fld{flex:1 1 18em}
.find .ob{margin-top:27px}
@media(max-width:519px){.find .ob{margin-top:0}}
.list{list-style:none;margin:0;padding:0}
.list li{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:var(--s2) var(--s4);padding:14px 0;border-top:1px solid var(--line);min-height:44px}
.list li:first-child{border-top:0}
.list.ruled li:first-child{border-top:1.5px solid var(--edge)}
.list.ruled li:last-child{border-bottom:1px solid var(--line)}
.list .main{min-width:0;flex:1 1 14em}
.list .main strong{font-weight:600;overflow-wrap:anywhere}
.list .meta{display:block;font-size:14px;line-height:1.45;color:var(--ink60);overflow-wrap:anywhere}
.feed{list-style:none;margin:0;padding:0}
.feed li{display:grid;grid-template-columns:8.75em minmax(0,1fr);gap:var(--s1) var(--s4);padding:var(--s3) 0;border-top:1px solid var(--line);font-size:15px;line-height:1.5}
.feed li:first-child{border-top:0}
.feed time{color:var(--ink60)}
.feed .what{min-width:0;overflow-wrap:anywhere}
.feed .what code{display:block;font:400 13px/1.4 var(--mono);color:var(--ink60)}
@media(max-width:519px){.feed li{grid-template-columns:1fr}}
.health{list-style:none;margin:0;padding:0}
.health li{display:grid;grid-template-columns:8.5em minmax(0,1fr);gap:var(--s1) var(--s3);align-items:center;padding:var(--s3) 0;border-top:1px solid var(--line)}
.health li:first-child{border-top:0}
.health .note{font-size:14px;line-height:1.5;color:var(--ink60);grid-column:2}
.health .st{white-space:normal;line-height:1.35}
@media(max-width:519px){.health li{grid-template-columns:1fr}.health .note{grid-column:1}}
.warnbox{background:#3A3322;color:#F6EBCB;box-shadow:inset 0 0 0 1px rgba(233,196,106,.28);border-radius:10px;padding:var(--s3) 18px;margin:var(--s4) 0}
.warnbox p{margin:0;font-size:16px;line-height:1.5}
.confirm-page{max-width:44em}
.confirm-form h2{margin-bottom:var(--s3)}
.confirm-form h1{font-size:clamp(26px,3vw,34px);margin-bottom:var(--s3)}
.confirm-form p{margin:0 0 var(--s3);max-width:40em}
.confirm-form ul{margin:0 0 var(--s4);padding-left:1.2em}
.confirm-form .form{margin-bottom:var(--s4)}
dialog.confirm{border:0;border-radius:14px;padding:28px;width:min(34em,calc(100vw - 32px));background:var(--warm);color:var(--text);box-shadow:0 0 0 1px var(--line),0 24px 64px rgba(0,0,0,.5)}
dialog.confirm::backdrop{background:rgba(0,0,0,.62)}
dialog.confirm .actions{margin-top:var(--s5)}
pre.json{margin:0;font:400 13px/1.55 var(--mono);background:var(--field);border-radius:6px;padding:var(--s4);overflow-x:auto;max-height:18em}
.pillrow{display:flex;gap:var(--s2);flex-wrap:wrap;align-items:center}
.inline{display:flex;gap:var(--s2);align-items:center;flex-wrap:wrap;margin:0}
.inline select{width:auto;min-width:8.5em}
.cols{display:grid;gap:var(--s4);align-items:start}
@media(min-width:900px){.cols{grid-template-columns:minmax(0,3fr) minmax(0,2fr)}}
.cols>.card+.card{margin-top:0}
.cols+.card.blk{margin-top:var(--s4)}
.stackv{display:grid;gap:var(--s4)}
.stackv>.card+.card{margin-top:0}
.chk-list{display:grid;gap:0}
.op details summary{cursor:pointer;min-height:44px;display:flex;align-items:center;gap:10px;list-style:none}
.op details summary::-webkit-details-marker{display:none}
.op details summary::before{content:"";flex:none;width:8px;height:8px;margin:0 2px;border:solid currentColor;border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .18s var(--settle)}
.op details[open]>summary::before{transform:translateY(-2px) rotate(45deg)}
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

/** The top of every page: one h1, a line of context, and the page's actions on the right. `kind` says what a name stands for. */
export function head(o: { kind?: string; title: string; sub?: string; meta?: string; acts?: string }) {
  return `<header class="op-head"><div>${o.kind ? `<p class="kind">${esc(o.kind)}</p>` : ""}<h1>${esc(o.title)}</h1>${o.sub ? `<p class="sub">${esc(o.sub)}</p>` : ""}${o.meta ? `<div class="head-meta">${o.meta}</div>` : ""}</div>${o.acts ? `<div class="acts">${o.acts}</div>` : ""}</header>`;
}

/** A part of a page: its name and a line about it on the left, what it holds on the right. `hint` and `body` are HTML. */
export function part(o: { id: string; title: string; hint?: string; body: string; section?: string; hidden?: boolean }) {
  return `<section class="part" aria-labelledby="${esc(o.id)}"${o.section ? ` id="${esc(o.section)}"` : ""}${o.hidden ? " hidden" : ""}><div><h2 id="${esc(o.id)}">${esc(o.title)}</h2>${o.hint ? `<p class="hint">${o.hint}</p>` : ""}</div><div class="part-b">${o.body}</div></section>`;
}

export function stat(o: { label: string; value: string; delta?: string; href?: string; title?: string }) {
  const inner = `<span class="name">${esc(o.label)}</span><span class="value">${esc(o.value)}</span>${o.delta ? `<span class="delta">${esc(o.delta)}</span>` : ""}`;
  const t = o.title ? ` title="${esc(o.title)}"` : "";
  const cls = o.value === "0" ? "stat zero" : "stat";
  return o.href ? `<a class="${cls}" href="${esc(o.href)}"${t}>${inner}</a>` : `<div class="${cls}"${t}>${inner}</div>`;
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

/** The round mark of who is signed in: the first letter of the name, or of the email address. Decoration only. */
export const avatar = (who: string) => `<i class="av" aria-hidden="true">${esc(Array.from(who.trim())[0] || "")}</i>`;

export type NavItem = { key: string; href: string; label: string; short: string; /** How many things wait for the person there, and what they are. */ waiting?: { n: number; what: string } };

export type ShellOpts = {
  /** The browser tab's title, complete. */
  title: string;
  nav: { items: NavItem[]; current: string; /** The nav's accessible name. */ label: string };
  /** Which dashboard this is, next to the mark. The account leaves it out. */
  where?: string;
  /** Who is signed in, at the end of the side bar. */
  me: string;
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

/** The dashboard shell: skip link, side bar (a bar with tabs on narrow screens), main column. Used by the operator pages and the account pages. */
export function shell(o: ShellOpts) {
  const tag = (i: NavItem) => (i.waiting?.n ? `<span class="tag"><span aria-hidden="true">${i.waiting.n}</span><span class="vh">${esc(` ${plural(i.waiting.n, i.waiting.what)} waiting`)}</span></span>` : "");
  const nav = `<nav class="op-nav" aria-label="${esc(o.nav.label)}"><ul>${o.nav.items.map((i) => `<li><a href="${esc(i.href)}"${i.key === o.nav.current ? ` aria-current="page"` : ""}><span class="long">${esc(i.label)}</span><span class="short">${esc(i.short)}</span>${tag(i)}</a></li>`).join("")}</ul></nav>`;
  return page(
    {
      title: o.title,
      page: o.script,
      legal: o.legal,
      css: kitCss + (o.css || ""),
      rail: `${o.where ? `<span class="where">${esc(o.where)}</span>` : ""}${nav}<div class="me">${o.me}</div>`,
      before: `<a class="skip" href="#main">Skip to content</a>`,
      clearance: o.clearance,
      jsOptional: o.jsOptional,
      head: o.head,
      data: o.data,
    },
    `<div class="op" id="main" tabindex="-1">${flash(o.flash)}${o.body}</div>`,
  );
}
