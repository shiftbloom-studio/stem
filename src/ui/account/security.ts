// SPDX-License-Identifier: MIT
// Security: passkeys, and where the person is signed in.
import { frame, head, esc, item, jsButton, stamp, needsScript, type Base } from "./shell";
import { confirmNeeded } from "../pages";
import { CONFIRM_TO_ADD_PASSKEY } from "../../util";
import { browserOf } from "../../ua";

export type PasskeyRow = { id: string; name: string | null; createdAt: unknown; backedUp: boolean; credentialID: string };
export type SessionRow = { id: string; userAgent: string | null; ipAddress: string | null; createdAt: unknown; current: boolean };

/** `access` is what this session may do with passkeys (passkeyAccess in src/operator/passkeys.ts). */
export function securityPage(b: Base, o: { passkeys: PasskeyRow[]; sessions: SessionRow[]; access: { allowed: boolean; until?: number } }) {
  const { allowed, until } = o.access;
  const keys = o.passkeys.length
    ? `<ul class="list">${o.passkeys.map((p) => item(p.name || "Passkey", `Added ${stamp(p.createdAt)}${p.backedUp ? " · synced" : ""}`, allowed ? jsButton("rename-passkey", "Rename", { id: p.id, name: p.name || "" }, "ob quiet sm", `Rename ${p.name || "this passkey"}`) + jsButton("remove-passkey", "Remove", { id: p.id, name: p.name || "this passkey", credential: p.credentialID }, "ob quiet sm", `Remove ${p.name || "this passkey"}`) : "")).join("")}</ul>`
    : `<p class="hint">No passkeys yet. You sign in with a code by email.</p>`;
  const sess = o.sessions.length
    ? `<ul class="list">${o.sessions.map((s) => item(`${browserOf(s.userAgent)}${s.current ? " (this one)" : ""}`, `Since ${stamp(s.createdAt)}${s.ipAddress ? ` · ${esc(s.ipAddress)}` : ""}`, s.current ? "" : jsButton("end-session", "End", { id: s.id }, "ob quiet sm", `End the session on ${browserOf(s.userAgent)}`))).join("")}</ul>`
    : `<p class="hint">This browser, since you signed in.</p>`;
  const reset = until ? `<p class="flash ok" role="status"><span><strong>Your passkey reset is running until ${stamp(until)}.</strong> Add your new passkey first, then remove the ones you lost.</span></p>` : "";
  const change = allowed
    ? `<div class="actions"><button class="ob" type="button" id="add-passkey" data-busy="Adding…" data-js hidden>Add a passkey</button></div>
  ${confirmNeeded}
  ${needsScript("Adding, renaming or removing a passkey")}`
    : `<p class="hint mt">You signed in with a code by email. Adding, renaming or removing a passkey takes one of the passkeys above.</p>
  <div class="actions"><a class="ob" href="${esc(CONFIRM_TO_ADD_PASSKEY)}">Sign in with a passkey</a><a class="ob quiet" href="/recover-me">Lost them all?</a></div>`;
  const body = `${head({ eyebrow: "your account", title: "Security", sub: "How you sign in, and where you are signed in right now." })}
${reset}<div class="stackv">
<section class="card" aria-labelledby="pk-h">
  <h2 id="pk-h">Passkeys</h2>
  <p class="hint">Each passkey lives on one device or in one password manager. A passkey signs you in, confirms the agents you allow and reveals the secrets shared with you.</p>
  ${keys}
  ${change}
</section>
<section class="card" aria-labelledby="ses-h">
  <h2 id="ses-h">Where you're signed in</h2>
  <p class="hint">Every browser and device that has a session with your account.</p>
  ${sess}
  <div class="actions"><button class="ob quiet" type="button" id="revoke-others" data-busy="Signing out…" data-js hidden>Sign out everywhere else</button><button class="ob quiet" type="button" id="sign-out" data-js hidden>Sign out</button></div>
  ${needsScript("Ending a session or signing out")}
</section>
</div>`;
  return frame({ ...b, area: "security", title: "Security", body });
}
