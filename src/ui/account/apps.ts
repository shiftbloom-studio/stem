// SPDX-License-Identifier: MIT
// Apps: the apps that can act for the person, and the button that ends that.
import { frame, head, item, jsButton, stamp, needsScript, type Base } from "./shell";

export type AppRow = { client_id: string; name: string; last_used: string | null };

export function appsPage(b: Base, o: { apps: AppRow[] }) {
  const list = o.apps.length
    ? `<ul class="list">${o.apps.map((a) => item(a.name, a.last_used ? `Last used ${stamp(a.last_used)}` : "Allowed", jsButton("remove-app", "Remove", { id: a.client_id, name: a.name }, "ob quiet sm", `Remove ${a.name}'s access`))).join("")}</ul>`
    : `<div class="empty"><h2>No apps yet</h2><p>Apps show up here once you sign in to them.</p></div>`;
  const body = `${head({ eyebrow: "your account", title: "Apps with access", sub: "Apps that can keep you signed in, or that you said yes to. Removing one ends its access to your account within ten minutes." })}
<section class="card" aria-label="Apps with access">${list}${needsScript("Removing an app")}</section>`;
  return frame({ ...b, area: "apps", title: "Apps", body });
}
