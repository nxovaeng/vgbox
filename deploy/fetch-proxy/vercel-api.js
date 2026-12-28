// Vercel function api/index.js: forward VPNGate CSV (US region viewpoint).
// Only the exact secret path returns CSV; everything else Hello World.
// Use the fixed project domain (vg-fetch.vercel.app), not a deployment URL.
export default async function handler(req, res) {
  const path = new URL(req.url, "http://x").pathname;
  if (path === "/vg-改成随机串") {
    const r = await fetch("https://www.vpngate.net/api/iphone/", {
      headers: { "User-Agent": "Mozilla/5.0" },
    });
    res.setHeader("Content-Type", "text/plain");
    res.send(await r.text());
    return;
  }
  res.send("Hello World!");
}
