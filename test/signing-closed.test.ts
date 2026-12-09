// No silent downgrade: when the configured signer's key can't be ensured, nothing that could sign reaches Better Auth.
// Its own fallback would sign with the newest live key of another algorithm (EdDSA here) while discovery says ML-DSA-65.
import { describe, it, expect, beforeAll, afterEach, vi } from "vitest";
import { decodeProtectedHeader } from "jose";
import { Browser } from "./support";
import { API, setup, codeFlow, clientCredentials, form, discovery } from "./signing-support";
import { deps } from "../src/signing";

describe("a signer that can't be created fails closed", () => {
  let nb: Browser, client: { client_id: string; client_secret: string };
  beforeAll(async () => {
    const s = await setup("EdDSA");
    await codeFlow(s.b, s.client, API); // a live EdDSA key exists, no ML-DSA-65 key
    client = s.client;
    nb = new Browser({ ...s.env, SIGNING_ALG: "ML-DSA-65" });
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
    expect(log).toHaveBeenCalledWith("[stem] SIGNING_ALG=ML-DSA-65 needs the webcrypto_modern_algorithms compatibility flag", "");
    expect((await nb.fetch("/api/auth/jwks")).status).toBe(503);
    expect((await discovery(nb)).id_token_signing_alg_values_supported).toEqual(["ML-DSA-65"]);
  });

  it("logs the real error otherwise, and recovers once key creation works", async () => {
    const spy = vi.spyOn(deps, "createJwk").mockRejectedValue(new Error("database is down"));
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    expect((await tokenRequest()).status).toBe(503);
    expect(log.mock.calls[0][0]).toContain("signing keys unavailable for SIGNING_ALG=ML-DSA-65");
    expect((log.mock.calls[0][1] as Error).message).toBe("database is down");
    spy.mockRestore();
    const token = await clientCredentials(nb, client);
    expect(decodeProtectedHeader(token).alg).toBe("ML-DSA-65");
  });
});
