// SPDX-License-Identifier: MIT
/** Font proxy: visitors only ever talk to stem's own origin, never to jsDelivr. */
const CDN = "https://cdn.jsdelivr.net/npm/@fontsource";
const ALLOWED = /^https:\/\/cdn\.jsdelivr\.net\/npm\/@fontsource\/(outfit|source-serif-4|jetbrains-mono)@5\/files\/[a-z0-9\-]+\.woff2$/;
const FACES = [
  { family: "Outfit", pkg: "outfit", weights: [500, 600] },
  { family: "Source Serif 4", pkg: "source-serif-4", weights: [400, 500, 600] },
  { family: "JetBrains Mono", pkg: "jetbrains-mono", weights: [400, 500] },
];
const YEAR = "public, max-age=31536000, immutable";
// Fonts are decoration. A slow upstream must cost a visitor seconds at most, so every fetch gives up after this.
const UPSTREAM_MS = 3000;

// The stylesheet is render-blocking, so it is written here and needs no upstream. Only the font files are fetched, and
// the font stacks in the pages fall back to system fonts while or if they don't arrive.
const proxied = (u: string) => `/assets/x?u=${encodeURIComponent(u)}`;

async function cached(req: Request, ctx: ExecutionContext, build: () => Promise<Response>) {
  const cache = (caches as unknown as { default: Cache }).default;
  const key = new Request(new URL(req.url).toString(), { method: "GET" });
  const hit = await cache.match(key);
  if (hit) return hit;
  const res = await build();
  if (res.ok) ctx.waitUntil(cache.put(key, res.clone()));
  return res;
}

export async function handleFonts(req: Request, ctx: ExecutionContext): Promise<Response | null> {
  const url = new URL(req.url);
  if (url.pathname === "/assets/fonts.css") {
    const css = FACES.flatMap(({ family, pkg, weights }) =>
      weights.map((w) => `@font-face{font-family:'${family}';font-style:normal;font-weight:${w};font-display:swap;src:url('${proxied(`${CDN}/${pkg}@5/files/${pkg}-latin-${w}-normal.woff2`)}') format('woff2')}`),
    ).join("\n");
    return new Response(css, { headers: { "content-type": "text/css; charset=utf-8", "cache-control": "public, max-age=86400, stale-while-revalidate=86400" } });
  }
  if (url.pathname === "/assets/x") {
    const u = url.searchParams.get("u") || "";
    if (!ALLOWED.test(u)) return new Response("not allowed", { status: 403 });
    return cached(req, ctx, async () => {
      const r = await fetch(u, { signal: AbortSignal.timeout(UPSTREAM_MS) }).catch(() => new Response(null, { status: 502 }));
      if (!r.ok) return new Response("upstream error", { status: 502 });
      return new Response(r.body, { headers: { "content-type": "font/woff2", "cache-control": YEAR } });
    });
  }
  return null;
}
