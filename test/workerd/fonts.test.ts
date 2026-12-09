// SPDX-License-Identifier: MIT
// The font proxy on the real runtime: `caches.default`, the allow-list and the fallback when upstream fails.
// Real: `caches.default`, the allow-list, the fallback. Stand-in: the upstream fetch is mocked.
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handleFonts } from "../../src/assets";

const get = async (url: string) => {
  const ctx = createExecutionContext();
  const res = await handleFonts(new Request(url), ctx);
  await waitOnExecutionContext(ctx);
  return res!;
};
const FONT = "https://cdn.fontshare.com/wf/ABC/abc/clash.woff2";

afterEach(() => vi.restoreAllMocks());

describe("font proxy", () => {
  it("falls back to the bundled mono faces when the CSS upstream fails, and caches the answer", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("upstream down"));
    const first = await get("https://stem.example.com/assets/fonts.css");
    expect(first.status).toBe(200);
    expect(await first.text()).toContain("JetBrains Mono");
    expect(spy).toHaveBeenCalledTimes(1);
    const again = await get("https://stem.example.com/assets/fonts.css");
    expect(await again.text()).toContain("JetBrains Mono");
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("proxies allowed font files once, then serves them from the cache", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("font-bytes"));
    const url = `https://stem.example.com/assets/x?u=${encodeURIComponent(FONT)}`;
    const first = await get(url);
    expect(first.headers.get("content-type")).toBe("font/woff2");
    expect(new TextDecoder().decode(await first.arrayBuffer())).toBe("font-bytes");
    const second = await get(url);
    expect(new TextDecoder().decode(await second.arrayBuffer())).toBe("font-bytes");
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("refuses other hosts and doesn't cache upstream errors", async () => {
    expect((await get(`https://stem.example.com/assets/x?u=${encodeURIComponent("https://evil.example/a.woff2")}`)).status).toBe(403);
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("no", { status: 500 }));
    const url = `https://stem.example.com/assets/x?u=${encodeURIComponent("https://cdn.fontshare.com/wf/ERR/err.woff2")}`;
    expect((await get(url)).status).toBe(502);
    expect((await get(url)).status).toBe(502);
    expect(spy).toHaveBeenCalledTimes(2);
  });
});
