// SPDX-License-Identifier: MIT
// Your data: the download first, and the one thing that can't be undone last and quiet.
import { frame, head, part, esc, type Base } from "./shell";

export function dataPage(b: Base) {
  const contact = b.ui.contact;
  const ask = contact ? `email <a href="mailto:${esc(contact)}?subject=${encodeURIComponent("Delete my stem account")}">${esc(contact)}</a>` : "contact the operator";
  const body = `${head({ title: "Your data", sub: "What stem keeps about you, and how to take it with you or have it removed." })}
<div class="stackv">
${part({
  id: "dl-h",
  title: "Download your data",
  hint: `Everything stem stores about you, as one JSON file: your account, passkeys, sessions, teams, invitations and apps${b.ui.secrets ? ", the secrets you shared and were sent" : ""}${b.ui.mandates ? ", and your agents' mandates (what each may do, until when, its state and the thumbprint of its key; not the requests they made)" : ""}.`,
  body: `<div class="actions"><a class="ob" href="/api/auth/stem/export" download>Download my data</a></div>`,
})}
${part({
  id: "del-h",
  title: "Delete your account",
  body: `<p class="hint">To have your account deleted, ${ask} from the address you sign in with. We then delete your account, passkeys, sessions and team memberships${b.ui.mandates ? ", and stop every agent you allowed" : ""}. Apps keep only what they stored themselves. It can't be undone.</p>`,
})}
</div>`;
  return frame({ ...b, area: "data", title: "Your data", body });
}
