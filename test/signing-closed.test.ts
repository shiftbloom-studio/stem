// No silent downgrade: when the configured signer's key can't be ensured, nothing that could sign reaches Better Auth.
// Its own fallback would sign with the newest live key of another algorithm (ML-DSA-65 here) while discovery says ML-DSA-87.
import { describe, it, expect, beforeAll, afterEach, vi } from "vitest";
import { decodeProtectedHeader } from "jose";
import { Browser, makeEnv } from "./support";
import { API, setup, codeFlow, clientCredentials, form, discovery } from "./signing-support";
import { deps, publishSigningKeys, resetSignerImports, ensureSigningKeys } from "../src/signing";
import { createAuth } from "../src/auth";

describe("a signer that can't be created fails closed", () => {
  let nb: Browser, client: { client_id: string; client_secret: string };
  beforeAll(async () => {
    const s = await setup("ML-DSA-65");
    await codeFlow(s.b, s.client, API); // a live ML-DSA-65 key exists, no ML-DSA-87 key
    client = s.client;
    nb = new Browser({ ...s.env, SIGNING_ALG: "ML-DSA-87" });
    nb.cookies = s.b.cookies;
  });
  afterEach(() => vi.restoreAllMocks());

  const tokenRequest = () => form(nb, "/api/auth/oauth2/token", client, { grant_type: "client_credentials", scope: "directory", resource: "https://stem.test/api/v1" });

  it("answers 503 with the flag hint, signs nothing and keeps discovery up", async () => {
    vi.spyOn(deps, "createJwk").mockRejectedValue(Object.assign(new Error("Unrecognized key generation algorithm"), { name: "NotSupportedError" }));
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const r = await tokenRequest();
    expect(r.status).toBe(503);
    expect(await r.text()).not.toContain("access_token");
    expect(log).toHaveBeenCalledWith("[stem] SIGNING_ALG=ML-DSA-87 needs the webcrypto_modern_algorithms compatibility flag", "");
    expect((await nb.fetch("/api/auth/jwks")).status).toBe(503);
    expect((await discovery(nb)).id_token_signing_alg_values_supported).toEqual(["ML-DSA-87"]);
  });

  it("logs the real error otherwise, and recovers once key creation works", async () => {
    const spy = vi.spyOn(deps, "createJwk").mockRejectedValue(new Error("database is down"));
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    expect((await tokenRequest()).status).toBe(503);
    expect(log.mock.calls[0][0]).toContain("signing keys unavailable for SIGNING_ALG=ML-DSA-87");
    expect((log.mock.calls[0][1] as Error).message).toBe("database is down");
    spy.mockRestore();
    const token = await clientCredentials(nb, client);
    expect(decodeProtectedHeader(token).alg).toBe("ML-DSA-87");
  });
});

describe("a signer key the runtime can't use fails closed", () => {
  afterEach(() => vi.restoreAllMocks());

  it("answers 503 with the flag hint when an ML-DSA-65 key exists but the flag is off", async () => {
    // Its own stem without a client: Better Auth seeds API resources once per process, and the guard answers first.
    const env = makeEnv({ SIGNING_ALG: "ML-DSA-65" });
    resetSignerImports();
    await publishSigningKeys(createAuth(env), env); // made while the flag was on
    const importKey = crypto.subtle.importKey.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(((...args: Parameters<SubtleCrypto["importKey"]>) =>
      String((args[2] as { name?: string }).name ?? args[2]).startsWith("ML-DSA") ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError")) : importKey(...args)) as never);
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const r = await new Browser(env).fetch("/api/auth/oauth2/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=client_credentials" });
    expect(r.status).toBe(503);
    expect(log).toHaveBeenCalledWith("[stem] SIGNING_ALG=ML-DSA-65 needs the webcrypto_modern_algorithms compatibility flag", "");
  });
});

describe("a check whose request went away", () => {
  it("doesn't stall the next request: nobody waits on another request's promise", async () => {
    const env = makeEnv({ SIGNING_ALG: "ML-DSA-65" });
    // A request the client cancelled on Workers: its work never settles.
    void ensureSigningKeys({ $context: new Promise<never>(() => {}) }, env);
    const next = ensureSigningKeys(createAuth(env), env).then(() => "done");
    const stalled = new Promise<string>((ok) => setTimeout(() => ok("stalled"), 3000));
    expect(await Promise.race([next, stalled])).toBe("done");
  });
});
