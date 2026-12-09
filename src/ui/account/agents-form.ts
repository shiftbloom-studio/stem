// SPDX-License-Identifier: MIT
// The "New mandate" page. Everything is a plain form that works without JavaScript; the script only keeps the summary
// in plain words up to date while the person chooses. Strict defaults: nothing the agent may do is ticked, one hour,
// no helpers, a budget. Longer lifetimes, more helper levels and "no cap" sit under "More options", closed.
import { frame, head, esc, type Base } from "./shell";
import { crumbs, field, errorSummary, hidden, type FieldError } from "../kit";
import { PRESETS, LIFETIMES, LONG_LIFETIMES, HELPERS, MORE_HELPERS, TOTAL_BYTES, TOTAL_CALLS, FILE_SIZES, type AppDef, type FormValues, type PresetKey } from "../../dashboard/agent-form";

const opts = (xs: readonly (readonly [number, string])[]) => xs.map(([n, label]) => ({ value: String(n), label }));
const msg = (errors: FieldError[], f: string) => errors.find((e) => e.field === f)?.message;

export function newMandatePage(b: Base, o: { apps: AppDef[]; values: FormValues; errors: FieldError[]; summary: string; hasPasskey: boolean; fromName?: string | null }) {
  const { apps, values: v, errors } = o;
  const e = (f: string) => msg(errors, f);
  const chips = (Object.keys(PRESETS) as PresetKey[])
    .map((k) => `<a class="chip" href="/account/agents/new?preset=${k}"${k === v.preset ? ` aria-current="true"` : ""}>${esc(PRESETS[k].title)}</a>`)
    .join("");
  const groups = apps.length
    ? apps.map((a, i) => {
        const mine = v.apps[i];
        const bad = e(`a${i}_act`);
        const boxes = a.actions.map((x, n) => `<div class="check"><input type="checkbox" id="f-a${i}_act${n ? `-${n}` : ""}" name="a${i}_act" value="${esc(x.key)}"${mine.actions.includes(x.key) ? " checked" : ""}${bad && n === 0 ? ` aria-invalid="true" aria-describedby="f-a${i}_act-err"` : ""}><label for="f-a${i}_act${n ? `-${n}` : ""}">${esc(x.label)}</label></div>`).join("");
        return `<fieldset class="fld group"><legend>At ${esc(a.name)}, it may</legend>${boxes}${bad ? `<p class="field-err" id="f-a${i}_act-err">${esc(bad)}</p>` : ""}
${field({ name: `a${i}_prefix`, label: "Only names starting with", value: mine.prefix, optional: true, mono: true, maxlength: 200, placeholder: "screens/", hint: "End with / for a folder. Leave empty for any name.", error: e(`a${i}_prefix`) })}
${field({ name: `a${i}_max`, label: "Largest single file", value: mine.max, select: opts(FILE_SIZES), error: e(`a${i}_max`) })}</fieldset>`;
      }).join("")
    : `<p class="flash err"><span>No app takes mandates on this stem yet.</span></p>`;
  const moreOpen = !!(v.ttl_long || v.helpers_more || v.nocap || e("ttl") || e("helpers"));
  const long = (v.ttl_long ? Number(v.ttl_long) : Number(v.ttl)) >= 7 * 86400;
  const body = `${crumbs([{ href: "/account/agents", label: "Agents" }, { label: "New mandate" }])}${head({ eyebrow: "agents", title: "New mandate", sub: o.fromName ? `Started from “${o.fromName}”. Change what you like, then create it. It gets a new ID.` : "Write down what an agent may do. You get an ID to give to it. Nothing is allowed until an agent asks with that ID and you confirm with your passkey." })}
${o.hasPasskey ? "" : `<div class="warnbox" role="note"><p><strong>You can write the terms now.</strong> To confirm an agent later you need a passkey. <a href="/account/security">Add a passkey</a></p></div>`}
${errorSummary(errors)}
<section class="card" aria-labelledby="start-h">
  <h2 id="start-h">Start from</h2>
  <nav class="filters" aria-label="Start from">${chips}</nav>
  <p class="small">${esc(PRESETS[v.preset].title)}: ${esc(PRESETS[v.preset].text)}. A starting point for the lifetime, helpers and totals only. You still choose what the agent may do.</p>
</section>
<form class="form-flow mt" method="post" action="/account/agents/new" id="mandate-form" novalidate>
  ${hidden("_csrf", b.csrf)}${hidden("preset", v.preset)}
  <div class="stackv">
  <div class="card stackv" id="f-form" tabindex="-1">
    <h2>What it is</h2>
    ${field({ name: "name", label: "Name", value: v.name, required: true, maxlength: 80, hint: "Only you see this.", error: e("name"), autocomplete: "off" })}
    ${field({ name: "purpose", label: "Purpose", value: v.purpose, required: true, maxlength: 200, hint: "Apps see this.", error: e("purpose"), autocomplete: "off" })}
  </div>
  <div class="card stackv">
    <h2>What it may do</h2>
    ${groups}
  </div>
  </div>
  <div class="stackv new-side">
  <div class="card stackv">
    <h2>How long, and how much</h2>
    ${field({ name: "ttl", label: "Lasts", value: v.ttl, select: opts(LIFETIMES), hint: "From the moment you confirm the agent.", error: e("ttl") })}
    ${long ? `<div class="warnbox" role="note"><p>That's a long time to trust a program you can't see. Shorter mandates are cheap to renew. Keep it?</p></div>` : ""}
    ${field({ name: "helpers", label: "Helpers", value: v.helpers, select: opts(HELPERS), hint: "A helper is another program your agent starts for a sub-task. It gets a copy with fewer rights, never more. “No helpers” means your agent works alone.", error: e("helpers") })}
    <div class="row2">
      ${field({ name: "bytes", label: "Data in total, up to", value: v.bytes, select: opts(TOTAL_BYTES), error: e("bytes") })}
      ${field({ name: "calls", label: "Requests in total, up to", value: v.calls, select: opts(TOTAL_CALLS), error: e("calls") })}
    </div>
    <p class="hint">A cap for everything the agent and its helpers do together. When it runs out, requests are refused.</p>
    <details class="more"${moreOpen ? " open" : ""}>
      <summary>More options</summary>
      <div class="stackv">
        ${field({ name: "ttl_long", label: "Longer than 7 days", value: v.ttl_long, select: [{ value: "", label: "No, use the time above" }, ...opts(LONG_LIFETIMES)], hint: "That's a long time to trust a program you can't see. Shorter mandates are cheap to renew." })}
        ${field({ name: "helpers_more", label: "More levels of helpers", value: v.helpers_more, select: [{ value: "", label: "No, use the choice above" }, ...opts(MORE_HELPERS)], hint: "Each level can start helpers of its own." })}
        <div class="check"><input type="checkbox" id="f-nocap" name="nocap" value="1"${v.nocap ? " checked" : ""}><label for="f-nocap">No cap on the totals<span class="small">It may do as much as it likes until the mandate ends.</span></label></div>
      </div>
    </details>
  </div>
  <div class="summary-box" role="group" aria-labelledby="sum-h"><span class="label" id="sum-h">In plain words</span><p id="summary" aria-live="polite">${esc(o.summary)}</p></div>
  <div class="actions"><button class="ob" type="submit" data-busy="Creating…">Create the mandate</button><a class="ob quiet" href="/account/agents">Cancel</a></div>
  </div>
</form>`;
  return frame({ ...b, area: "agents", title: "New mandate", body, data: { summary: "/account/agents/new/summary" } });
}
