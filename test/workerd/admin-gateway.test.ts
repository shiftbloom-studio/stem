// SPDX-License-Identifier: MIT
// The admin gateway through real service bindings (see vitest.config.ts). What a token has to prove is tested in
// test/admin-gateway.test.ts; here: the entrypoint is there, and a binding opens nothing by itself.
import { env } from "cloudflare:workers";
import { describe, it, expect } from "vitest";
import type { AdminGateway } from "../../src/index";

type Admin = Pick<AdminGateway, "run">;
const admin = (env as unknown as { ADMIN: Admin }).ADMIN;
const other = (env as unknown as { ADMIN_OTHER: Admin }).ADMIN_OTHER;

describe("AdminGateway over a service binding", () => {
  it("runs nothing without an operator's token", async () => {
    expect(await admin.run("", "overview", [])).toEqual({ granted: false, reason: "sign_in_required" });
    expect(await admin.run("not-a-token", "deletePerson", ["u1", "someone@example.com"])).toEqual({ granted: false, reason: "sign_in_required" });
  });

  it("refuses a binding that names another app", async () => {
    expect(await other.run("not-a-token", "overview", [])).toEqual({ granted: false, reason: "wrong_app" });
  });
});
