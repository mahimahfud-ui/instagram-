/**
 * Static shell for Cloudflare. Full Instagram login + instagrapi runs on Render
 * (see render.yaml). This Worker only serves public/ and /healthz.
 */
async function fetchAsset(env, request, url) {
  if (!env.ASSETS) return null;
  const method = request.method === "HEAD" ? "HEAD" : "GET";
  let res = await env.ASSETS.fetch(
    new Request(url.toString(), { method, headers: request.headers, redirect: "manual" })
  );
  for (let hop = 0; hop < 3; hop++) {
    if (res.status < 300 || res.status >= 400) break;
    const loc = res.headers.get("Location");
    if (!loc) break;
    const next = new URL(loc, url);
    if (next.pathname === url.pathname) break;
    url = next;
    res = await env.ASSETS.fetch(
      new Request(url.toString(), { method, headers: request.headers, redirect: "manual" })
    );
  }
  return res;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      return new Response(JSON.stringify({ status: "ok", runtime: "cloudflare-static" }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    if (env.ASSETS) {
      let asset = await fetchAsset(env, request, url);
      if (asset && asset.status === 404 && (url.pathname === "/" || url.pathname === "")) {
        asset = await fetchAsset(env, request, new URL("/index.html", url));
      }
      if (asset && asset.status !== 404) {
        const headers = new Headers(asset.headers);
        headers.set("X-Content-Type-Options", "nosniff");
        const body = asset.status === 304 || asset.status === 204 ? null : asset.body;
        return new Response(body, { status: asset.status, headers });
      }
    }
    return new Response("Not found", { status: 404 });
  },
};
