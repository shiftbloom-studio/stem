// SPDX-License-Identifier: MIT
// Teams: the person's teams and which one apps open first.
import { frame, head, esc, item, jsButton, needsScript, type Base } from "../../../ui/account/shell";

export type TeamRow = { id: string; name: string; role: string; primary: boolean; stem_wide: boolean };

export function teamsPage(b: Base, o: { teams: TeamRow[] }) {
  const list = o.teams.length
    ? `<ul class="list">${o.teams.map((t) => item(t.name, esc([t.primary ? "Primary" : "", t.role, t.stem_wide ? "all apps" : ""].filter(Boolean).join(" · ")), t.primary ? "" : jsButton("make-primary", "Make primary", { id: t.id }, "ob quiet sm", `Make ${t.name} your primary team`))).join("")}</ul>`
    : `<div class="empty"><h2>No teams yet</h2><p>Apps add you to teams when someone invites you. They show up here.</p></div>`;
  const body = `${head({ eyebrow: "your account", title: "Teams", sub: "Your primary team is the one apps open first." })}
<section class="card" aria-label="Your teams">${list}${needsScript("Changing your primary team")}</section>`;
  return frame({ ...b, area: "teams", title: "Teams", body });
}
