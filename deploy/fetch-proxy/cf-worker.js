// Cloudflare Worker: forward VPNGate CSV (different egress viewpoint).
// Root and every other path return Hello World; only the exact secret
// path fetches the CSV, so scanners cost ~no CPU. Replace the path.
export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/vg-改成随机串") {
      const r = await fetch("https://www.vpngate.net/api/iphone/", {
        headers: { "User-Agent": "Mozilla/5.0" },
      });
      return new Response(await r.text(), {
        headers: { "Content-Type": "text/plain" },
      });
    }
    return new Response("Hello World!");
  },
};
