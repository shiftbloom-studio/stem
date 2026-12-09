// Smoke test for a local `wrangler dev` (workerd): discovery, JWKS, client credentials, code flow with a JWT and an
// opaque access token, userinfo, introspect, revoke and end-session. Prints one line per step. Local use only.
// usage: OPERATOR_TOKEN=... [EMAIL=you@example.com] node tools/oidc-smoke.mjs <base> <wrangler dev log file>
// Needs STEM_URL=<base>, DEV_LOG_EMAIL=true and RESOURCES=https://shared.test/api in the dev server (sign-in codes are read from its log).
import { readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { createLocalJWKSet, jwtVerify, decodeProtectedHeader, decodeJwt } from "jose";

const [base, logfile] = process.argv.slice(2);
const env = { OPERATOR_TOKEN: process.env.OPERATOR_TOKEN };
const RES = "https://shared.test/api", CB = "https://app.test/auth/callback", LOGOUT = "https://app.test/";
const jar = new Map();
// Responses end up in these lines: keep each on one line, whatever the server sent.
const log = (step, status, extra = "") => console.log(`${step.padEnd(34)} ${String(status).padEnd(4)} ${extra}`.replace(/\p{Cc}+/gu, " "));

async function f(path, init = {}) {
  const h = new Headers(init.headers);
  h.set("origin", base);
  if (jar.size) h.set("cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
  const r = await fetch(base + path, { ...init, headers: h, redirect: "manual" });
  for (const c of r.headers.getSetCookie()) { const [p] = c.split(";"); const i = p.indexOf("="); const v = p.slice(i + 1); v ? jar.set(p.slice(0, i), v) : jar.delete(p.slice(0, i)); }
  return r;
}
const json = async (r) => { const t = await r.text(); try { return JSON.parse(t); } catch { return { _text: t.slice(0, 300) }; } };
const hdr = (t) => { const h = decodeProtectedHeader(t); return `alg=${h.alg} kid=${h.kid?.slice(0, 8)}… typ=${h.typ} bytes=${Buffer.byteLength(t)}`; };
const form = (path, body, auth) => f(path, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...(auth ? { authorization: auth } : {}) }, body: new URLSearchParams(body) });

let r = await f("/.well-known/openid-configuration");
let j = await json(r);
log("discovery", r.status, `id_token_signing_alg_values_supported=${JSON.stringify(j.id_token_signing_alg_values_supported)} ${j._text ?? ""}`);

r = await f("/api/auth/jwks");
j = await json(r);
log("jwks", r.status, j.keys ? j.keys.map((k) => `${k.kty}/${k.alg}/kid=${k.kid?.slice(0, 8)}…/pub=${k.pub?.length ?? "-"}chars`).join("; ") : JSON.stringify(j).slice(0, 400));
const jwks = j.keys ? createLocalJWKSet(j) : null;

const op = (path, body) => f(`/api/v1/operator${path}`, { method: body ? "POST" : "GET", body: body ? JSON.stringify(body) : undefined, headers: { authorization: `Bearer ${env.OPERATOR_TOKEN}`, "content-type": "application/json" } });
r = await op("/clients", { app: "demo", name: "Demo", uri: "https://app.test", redirect_uris: [CB], post_logout_redirect_uris: [LOGOUT], resources: [RES], skip_consent: true });
const client = await json(r);
log("operator: create client", r.status, client.client_id ? "ok" : JSON.stringify(client).slice(0, 300));
if (!client.client_id) process.exit(1);
const basic = "Basic " + Buffer.from(`${client.client_id}:${client.client_secret}`).toString("base64");

// client credentials
r = await form("/api/auth/oauth2/token", { grant_type: "client_credentials", scope: "directory", resource: `${base}/api/v1` }, basic);
j = await json(r);
log("token: client_credentials", r.status, j.access_token ? hdr(j.access_token) : JSON.stringify(j).slice(0, 400));
if (j.access_token) {
  const d = await f("/api/v1/orgs", { headers: { authorization: `Bearer ${j.access_token}` } });
  log("directory API with that token", d.status, "(stem's own jose verifier on workerd)");
  if (jwks) { try { await jwtVerify(j.access_token, jwks, { issuer: base, audience: `${base}/api/v1` }); log("node jose verifies workerd token", "ok"); } catch (e) { log("node jose verifies workerd token", "FAIL", e.message); } }
}

// sign in with an email code
const email = process.env.EMAIL || "ada@example.com";
r = await f("/api/auth/email-otp/send-verification-otp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email, type: "sign-in" }) });
log("sign-in: send code", r.status);
await new Promise((res) => setTimeout(res, 500));
const logText = readFileSync(logfile, "utf8");
const at = logText.lastIndexOf("[mail] to=" + email);
const code = /(\d{6})/.exec(logText.slice(at))?.[1];
r = await f("/api/auth/sign-in/email-otp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email, otp: code }) });
log("sign-in: verify code", r.status);

async function flow(resource, label) {
  const verifier = randomBytes(32).toString("base64url");
  const q = new URLSearchParams({ response_type: "code", client_id: client.client_id, redirect_uri: CB, scope: "openid profile email offline_access", state: "s", nonce: "n", code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256" });
  if (resource) q.set("resource", resource);
  const a = await f(`/api/auth/oauth2/authorize?${q}`);
  let loc = a.headers.get("location") || "";
  let body = "";
  if (!loc) { body = await a.text(); try { loc = JSON.parse(body).url || ""; } catch {} }
  const c = loc ? new URL(loc, base).searchParams.get("code") : null;
  log(`authorize (${label})`, a.status, c ? "code issued" : `${loc} ${body.slice(0, 200)}`);
  if (!c) return null;
  const t = await form("/api/auth/oauth2/token", { grant_type: "authorization_code", code: c, redirect_uri: CB, code_verifier: verifier }, basic);
  const tj = await json(t);
  log(`token: authorization_code (${label})`, t.status, tj.access_token ? "" : JSON.stringify(tj).slice(0, 400));
  if (!tj.access_token) return null;
  if (tj.access_token.split(".").length === 3) log("  access token", "", hdr(tj.access_token)); else log("  access token", "", "opaque");
  log("  id token", "", hdr(tj.id_token));
  const idp = decodeJwt(tj.id_token);
  const alg = decodeProtectedHeader(tj.id_token).alg;
  const expect = alg.startsWith("ML-DSA") ? createHash("shake256", { outputLength: 64 }).update(tj.access_token, "ascii").digest().subarray(0, 32).toString("base64url") : createHash("sha512").update(tj.access_token, "ascii").digest().subarray(0, 32).toString("base64url");
  log("  at_hash", idp.at_hash === expect ? "ok" : "BAD", `claim=${idp.at_hash}`);
  if (jwks) { try { await jwtVerify(tj.id_token, jwks, { issuer: base, audience: client.client_id }); log("  node jose verifies ID token", "ok"); } catch (e) { log("  node jose verifies ID token", "FAIL", e.message); } }
  return tj;
}
const jwtT = await flow(RES, "JWT access token");
const opq = await flow(null, "opaque access token");

for (const [label, tk] of [["JWT", jwtT], ["opaque", opq]]) {
  if (!tk) continue;
  r = await f("/api/auth/oauth2/userinfo", { headers: { authorization: `Bearer ${tk.access_token}` } });
  j = await json(r);
  log(`userinfo (${label} access token)`, r.status, j.email ?? JSON.stringify(j).slice(0, 300));
  r = await form("/api/auth/oauth2/introspect", { token: tk.access_token }, basic);
  j = await json(r);
  log(`introspect (${label} access token)`, r.status, `active=${j.active} ${j.active ? "" : JSON.stringify(j).slice(0, 200)}`);
}
if (opq) {
  r = await form("/api/auth/oauth2/revoke", { token: opq.access_token, token_type_hint: "access_token" }, basic);
  log("revoke (opaque access token)", r.status);
  r = await form("/api/auth/oauth2/introspect", { token: opq.access_token }, basic);
  log("introspect after revoke", r.status, `active=${(await json(r)).active}`);
}
if (jwtT?.refresh_token) {
  r = await form("/api/auth/oauth2/revoke", { token: jwtT.refresh_token, token_type_hint: "refresh_token" }, basic);
  log("revoke (refresh token)", r.status);
}
if (opq) {
  r = await f(`/api/auth/oauth2/end-session?${new URLSearchParams({ id_token_hint: opq.id_token, post_logout_redirect_uri: LOGOUT, state: "x" })}`);
  const eb = r.headers.get("location") ? "" : (await r.text()).slice(0, 300);
  log("end-session (id_token_hint)", r.status, `location=${r.headers.get("location") ?? eb}`);
}
