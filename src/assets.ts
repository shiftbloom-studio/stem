// SPDX-License-Identifier: MIT
/** Font proxy: visitors only ever talk to stem's own origin, never to Fontshare or jsDelivr. */
const FONT_CSS = "https://api.fontshare.com/v2/css?f[]=clash-display@500,600&f[]=general-sans@400,500,600&display=swap";
const MONO = (w: number) => `https://cdn.jsdelivr.net/npm/@fontsource/jetbrains-mono@5/files/jetbrains-mono-latin-${w}-normal.woff2`;
const ALLOWED = /^https:\/\/(cdn\.fontshare\.com\/wf\/[A-Za-z0-9_\-/]+\.(woff2|woff|ttf)|cdn\.jsdelivr\.net\/npm\/@fontsource\/jetbrains-mono@5\/files\/[a-z0-9\-]+\.woff2)$/;
const YEAR = "public, max-age=31536000, immutable";
// Fonts are decoration. A slow upstream must cost a visitor seconds at most, so every fetch gives up after this.
const UPSTREAM_MS = 3000;

// The stylesheet is render-blocking, and the CSP rules out the usual non-blocking tricks (an onload handler or a
// script that swaps the media attribute). So /assets/fonts.css itself is always fast: it is cached at the edge,
// its upstream fetch has a timeout, and when the upstream fails it answers at once with this body. It names the
// same families as the real stylesheet and maps them to system fonts, so the page renders in the same layout
// either way. The fallback is only kept for a minute.
const SYSTEM = (family: string, weights: string, ...local: string[]) =>
  `@font-face{font-family:'${family}';font-style:normal;font-weight:${weights};font-display:swap;src:${local.map((l) => `local('${l}')`).join(",")}}\n`;
export const FALLBACK_CSS =
  SYSTEM("Clash Display", "500 600", "Segoe UI Semibold", "SF Pro Display", "Helvetica Neue", "Arial") +
  SYSTEM("General Sans", "400 600", "Segoe UI", "SF Pro Text", "Helvetica Neue", "Arial");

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
  if (url.pathname === "/assets/fonts.css")
    return cached(req, ctx, async () => {
      let css = "";
      try {
        const r = await fetch(FONT_CSS, { cf: { cacheTtl: 86400 }, signal: AbortSignal.timeout(UPSTREAM_MS) } as RequestInit);
        if (r.ok) css = await r.text();
      } catch {}
      const live = css.length > 0;
      if (!live) css = FALLBACK_CSS;
      css = css.replace(/url\((['"]?)(?:https?:)?\/\/(cdn\.fontshare\.com\/[^'")]+)\1\)/g, (_m, _q, path) => `url('${proxied("https://" + path)}')`);
      for (const w of [400, 500]) css += `@font-face{font-family:'JetBrains Mono';font-style:normal;font-weight:${w};font-display:swap;src:url('${proxied(MONO(w))}') format('woff2')}\n`;
      return new Response(css, { headers: { "content-type": "text/css; charset=utf-8", "cache-control": live ? "public, max-age=86400, stale-while-revalidate=86400" : "public, max-age=60" } });
    });
  if (url.pathname === "/assets/x") {
    const u = url.searchParams.get("u") || "";
    if (!ALLOWED.test(u)) return new Response("not allowed", { status: 403 });
    return cached(req, ctx, async () => {
      const r = await fetch(u, { signal: AbortSignal.timeout(UPSTREAM_MS) }).catch(() => new Response(null, { status: 502 }));
      if (!r.ok) return new Response("upstream error", { status: 502 });
      const type = u.endsWith(".woff") ? "font/woff" : u.endsWith(".ttf") ? "font/ttf" : "font/woff2";
      return new Response(r.body, { headers: { "content-type": type, "cache-control": YEAR } });
    });
  }
  return null;
}
