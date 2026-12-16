// SPDX-License-Identifier: MIT
// What a person can set about themselves: a display name with a fixed shape, and nothing else.
import { describe, it, expect, beforeAll } from "vitest";
import type { DatabaseSync } from "node:sqlite";
import type { Env } from "../src/env";
import { cleanName, NAME_MAX } from "../src/util";
import { Browser, makeEnv, sent, signIn } from "./support";

const UPDATE = "/api/auth/update-user";

describe("cleanName", () => {
  it("trims, and keeps names in any script", () => {
    expect(cleanName("  Pat Example  ")).toBe("Pat Example");
    for (const n of ["Zoë", "山田 太郎", "محمد", "O'Neil-Smith Jr.", "🌱 Pat", "x".repeat(NAME_MAX)]) expect(cleanName(n), n).toBe(n);
    expect(cleanName("")).toBe("");
  });
  it("counts characters, not UTF-16 units", () => {
    expect(cleanName("🌱".repeat(NAME_MAX))).toBe("🌱".repeat(NAME_MAX));
    expect(cleanName("🌱".repeat(NAME_MAX + 1))).toBeNull();
  });
  it("refuses long names, control characters, line breaks and characters that reorder text", () => {
    for (const n of ["x".repeat(NAME_MAX + 1), "x".repeat(1_000_000), "a\nb", "a\r\nb", "a\tb", "a\u0000b", "a\u007fb", "a\u0085b", "a\u2028b", "a\u2029b", "a\u202eb", "a\u2066b"]) expect(cleanName(n), JSON.stringify(n.slice(0, 12))).toBeNull();
  });
  it("refuses anything that is not text", () => {
    for (const v of [null, undefined, 1, true, {}, ["a"]]) expect(cleanName(v)).toBeNull();
  });
});

describe("the profile a person can set", () => {
  let env: Env;
  let b: Browser;
  let id: string;
  beforeAll(async () => {
    env = makeEnv();
    b = new Browser(env);
    id = (await signIn(b, "pat@example.test")).id;
  });
  const stored = () => (env.DB as unknown as DatabaseSync).prepare(`select name, image from user where id = ?`).get(id) as { name: string; image: string | null };

  it("stores a name, trimmed", async () => {
    expect((await b.json(UPDATE, { name: "  Pat Example " })).status).toBe(200);
    expect(stored().name).toBe("Pat Example");
  });

  it("refuses names outside the rules and leaves the stored one alone", async () => {
    for (const name of ["", "   ", "x".repeat(NAME_MAX + 1), "Pat\nExample", "Pat\u202eelpmaxE", 7, null, { a: 1 }]) {
      const r = await b.json(UPDATE, { name });
      expect(r.status, JSON.stringify(name)).toBe(400);
    }
    const r = await b.json(UPDATE, { name: "x".repeat(NAME_MAX + 1) });
    expect(((await r.json()) as { code?: string }).code).toBe("INVALID_NAME");
    expect(stored().name).toBe("Pat Example");
  });

  it("takes no profile picture", async () => {
    for (const image of ["https://example.test/a.png", "javascript:alert(1)", "data:image/png;base64,AAAA", ""]) {
      const r = await b.json(UPDATE, { image });
      expect(r.status, image).toBe(400);
    }
    const both = await b.json(UPDATE, { name: "Pat", image: "https://example.test/a.png" });
    expect(both.status).toBe(400);
    expect(((await both.json()) as { code?: string }).code).toBe("INVALID_PROFILE");
    expect(stored()).toEqual({ name: "Pat Example", image: null });
  });

  it("applies the same rules to the name a first sign-in brings", async () => {
    const first = async (email: string, extra: Record<string, unknown>) => {
      const nb = new Browser(env, "198.51.100.77");
      expect((await nb.json("/api/auth/email-otp/send-verification-otp", { email, type: "sign-in" })).status).toBe(200);
      const code = /(\d{6})/.exec(sent.filter((m) => m.to === email).at(-1)!.text)![1];
      return nb.json("/api/auth/sign-in/email-otp", { email, otp: code, ...extra });
    };
    const row = (email: string) => (env.DB as unknown as DatabaseSync).prepare(`select name, image from user where email = ?`).get(email) as { name: string; image: string | null } | undefined;

    expect((await first("long@example.test", { name: "x".repeat(500) })).status).toBe(400);
    expect(row("long@example.test")).toBeUndefined();
    expect((await first("pic@example.test", { image: "https://example.test/a.png" })).status).toBe(400);
    expect(row("pic@example.test")).toBeUndefined();
    expect((await first("named@example.test", { name: " Sam Example " })).status).toBe(200);
    expect(row("named@example.test")).toEqual({ name: "Sam Example", image: null });
  });
});
