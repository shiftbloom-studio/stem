// SPDX-License-Identifier: MIT
// What stem calls a new passkey (src/passkey-name.ts), and who may rename one.
import { describe, it, expect } from "vitest";
import { authenticatorLabel, freeName } from "../src/passkey-name";
import { PASSKEY_SIGN_IN_NEEDED } from "../src/operator/passkeys";
import { NAME_MAX } from "../src/util";
import { Browser, ORIGIN, signIn } from "./support";
import { makeEnv, browser, rows, SoftPasskey } from "./operator-support";
import { registration } from "./registration";

const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
const ZERO = "00000000-0000-0000-0000-000000000000";
const RENAME = "/api/auth/passkey/update-passkey";

async function add(b: Browser, how: Parameters<typeof registration>[2]) {
  const opts = (await (await b.fetch("/api/auth/passkey/generate-register-options")).json()) as { challenge: string; rp: { id: string } };
  const r = await b.json("/api/auth/passkey/verify-registration", { response: registration(opts, ORIGIN, how) });
  expect(r.status, await r.clone().text()).toBe(200);
  return ((await r.json()) as { name: string }).name;
}

describe("the name of a new passkey", () => {
  it("says where the passkey lives, not which computer added it", () => {
    const on = (a: Parameters<typeof authenticatorLabel>[0]) => authenticatorLabel({ aaguid: ZERO, userAgent: WINDOWS, ...a });
    expect(on({ attachment: "cross-platform", transports: ["nfc", "usb"] })).toBe("Security key");
    expect(on({ attachment: "cross-platform", transports: [] })).toBe("Security key");
    expect(on({ transports: ["usb"] })).toBe("Security key");
    expect(on({ attachment: "cross-platform", transports: ["hybrid", "internal"] })).toBe("Phone or tablet");
    expect(on({ attachment: "platform", transports: ["internal"] })).toBe("Windows");
    expect(on({ transports: [] })).toBe("Passkey");
  });

  it("uses the product when the browser tells it", () => {
    expect(authenticatorLabel({ aaguid: "08987058-cadc-4b81-b6e1-30de50dcbe96", attachment: "platform", transports: ["internal"], userAgent: WINDOWS })).toBe("Windows Hello");
    expect(authenticatorLabel({ aaguid: "bada5566-a7aa-401f-bd96-45619a55120d", attachment: "platform", transports: ["hybrid", "internal"], userAgent: WINDOWS })).toBe("1Password");
  });

  it("counts on when a name is taken", () => {
    expect(freeName("Security key", [null, "Mac"])).toBe("Security key");
    expect(freeName("Security key", ["Security key", "Security key 2"])).toBe("Security key 3");
  });

  it("names two security keys added through the browser", async () => {
    const b = browser(makeEnv({ OPERATORS: "" }));
    await signIn(b, "keys@example.test");
    const key = { attachment: "cross-platform", transports: ["nfc", "usb"] };
    expect(await add(b, key)).toBe("Security key");
    expect(await add(b, key)).toBe("Security key 2");
    expect(await add(b, {})).toBe("Mac");
  });
});

describe("renaming a passkey", () => {
  it("takes a passkey sign-in and a printable name", async () => {
    const env = makeEnv();
    const b = browser(env);
    const user = await signIn(b, "rename@example.test");
    const key = new SoftPasskey(env, user.id);
    const row = () => rows<{ id: string; name: string }>(env, `select "id", "name" from "passkey" where "credentialID" = ?`, key.id)[0];
    const { id } = row();

    const refused = await b.json(RENAME, { id, name: "YubiKey" });
    expect(refused.status).toBe(403);
    expect(((await refused.json()) as { code?: string }).code).toBe(PASSKEY_SIGN_IN_NEEDED);

    await key.signIn(b);
    for (const name of ["", "  ", "a\nb", "x".repeat(NAME_MAX + 1)]) expect((await b.json(RENAME, { id, name })).status).toBe(400);
    expect(row().name).toBe("Test key");
    expect((await b.json(RENAME, { id, name: "  YubiKey " })).status).toBe(200);
    expect(row().name).toBe("YubiKey");
  });

  it("refuses someone else's passkey", async () => {
    const env = makeEnv();
    const a = browser(env), b = browser(env);
    const owner = await signIn(a, "owner@example.test");
    const theirs = new SoftPasskey(env, owner.id);
    const other = await signIn(b, "other@example.test");
    await new SoftPasskey(env, other.id).signIn(b);
    const { id } = rows<{ id: string }>(env, `select "id" from "passkey" where "credentialID" = ?`, theirs.id)[0];
    expect((await b.json(RENAME, { id, name: "Mine" })).status).toBe(401);
    expect(rows<{ name: string }>(env, `select "name" from "passkey" where "id" = ?`, id)[0].name).toBe("Test key");
  });
});
