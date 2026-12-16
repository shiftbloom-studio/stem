// SPDX-License-Identifier: MIT
// Secrets: what people shared with the person (reveal needs a passkey), and, for team admins, the form to share one.
// The lists and the reveal run in /assets/app.js (src/suite/client/secrets.ts) because a reveal is a passkey ceremony.
import { frame, head, type Base } from "../../../ui/account/shell";

export function secretsPage(b: Base) {
  const body = `${head({ eyebrow: "your account", title: "Secrets", sub: "API tokens and other secrets people shared with you. Revealing one needs your passkey, and the person who shared it sees when you did." })}
<noscript><p class="flash info" role="note"><span>Secrets are listed and revealed with a script, because a reveal needs your passkey. Switch JavaScript on for this site to see them.</span></p></noscript>
<div class="stackv">
<section class="card" aria-labelledby="recv-h" id="secrets">
  <h2 id="recv-h">Shared with you</h2>
  <ul class="list" id="secret-list" aria-live="polite"></ul>
  <div class="stack-sm" id="secret-shown" hidden>
    <div class="fld"><label for="secret-value"><span id="secret-shown-name">Secret</span></label><input id="secret-value" class="mono-in" readonly autocomplete="off" spellcheck="false"></div>
    <div class="actions"><button class="ob sm" type="button" id="secret-copy">Copy</button><button class="ob quiet sm" type="button" id="secret-hide">Hide</button></div>
    <p class="small">It hides again after a minute. Store it where it's needed, not in chats or email.</p>
  </div>
</section>
<section class="card quiet" id="sharing" aria-labelledby="share-h" hidden>
  <h2 id="share-h">Share a secret</h2>
  <p class="hint">For owners and admins of a stem-wide team. The value is encrypted at once; nobody can read it here again, you included. People reveal it with their passkey.</p>
  <details class="more" id="share-more">
    <summary>Write a secret to share</summary>
    <form class="form" id="share-form" novalidate autocomplete="off">
      <div class="fld"><label for="share-name">Name</label><input id="share-name" name="name" maxlength="80" required placeholder="Cloudflare API token"></div>
      <div class="fld"><label for="share-value">Secret</label><textarea id="share-value" class="mono-in" name="value" rows="3" maxlength="8192" required spellcheck="false" autocomplete="off"></textarea></div>
      <div class="fld"><label for="share-note">Note <span class="opt">(optional)</span></label><input id="share-note" name="note" maxlength="500" placeholder="What it's for, where it works"></div>
      <div class="fld"><label for="share-emails">Share with (email addresses)</label><input id="share-emails" name="emails" placeholder="name@example.com, …" autocomplete="off"></div>
      <div class="fld"><label for="share-team">Or everyone in a team</label><select id="share-team" name="team_id"><option value="">No team</option></select></div>
      <div class="fld"><label for="share-expires">Expires</label><select id="share-expires" name="expires_in_days"><option value="1">In 1 day</option><option value="7">In 7 days</option><option value="30" selected>In 30 days</option><option value="90">In 90 days</option><option value="365">In a year</option><option value="">Never</option></select></div>
      <div class="check"><input type="checkbox" id="share-once" name="once"><label for="share-once">Each person can reveal it only once</label></div>
      <div class="actions"><button class="ob" type="submit" data-busy="Sharing…">Share</button><span class="small" id="share-done" hidden role="status">Shared.</span></div>
    </form>
  </details>
  <h3 class="mt">What you shared</h3>
  <ul class="list" id="shared-list"></ul>
  <ol class="list" id="secret-trail" hidden aria-label="Trail of the secret you picked"></ol>
</section>
</div>`;
  return frame({ ...b, area: "secrets", title: "Secrets", body });
}
