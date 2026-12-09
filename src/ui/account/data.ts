// SPDX-License-Identifier: MIT
// Your data: the download first, and the one thing that can't be undone last and quiet.
import { frame, head, needsScript, type Base } from "./shell";

export function dataPage(b: Base) {
  const body = `${head({ eyebrow: "your account", title: "Your data", sub: "What stem keeps about you, and how to take it with you or have it removed." })}
<div class="stackv">
<section class="card" aria-labelledby="dl-h">
  <h2 id="dl-h">Download your data</h2>
  <p class="hint">Everything stem stores about you, as one JSON file: your account, passkeys, sessions, teams, invitations and apps${b.ui.secrets ? ", the secrets you shared and were sent" : ""}${b.ui.mandates ? ", and your agents' mandates (what each may do, until when, its state and the thumbprint of its key; not the requests they made)" : ""}.</p>
  <div class="actions"><a class="ob" href="/api/auth/stem/export" download>Download my data</a></div>
</section>
<section class="card quiet" aria-labelledby="del-h">
  <h2 id="del-h">Delete your account</h2>
  <p class="hint">This removes your account, passkeys, sessions and team memberships at once${b.ui.mandates ? ", and stops every agent you allowed" : ""}. Apps keep only what they stored themselves. It can't be undone.</p>
  <div class="actions"><button class="ob danger" type="button" id="delete-account" data-js hidden>Delete my account</button></div>
  ${needsScript("Deleting your account")}
</section>
</div>`;
  return frame({ ...b, area: "data", title: "Your data", body });
}
