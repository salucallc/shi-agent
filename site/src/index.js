// shi.saluca.com: an assets-only Worker that adds two things to what Workers Assets serves.
// 1. The charset on HTML. Workers Assets sends `text/html` with none, and link-preview bots
//    trust the header over the <meta> tag (the agi.saluca.com pattern).
// 2. Security headers. The page runs only its own inline scripts, pinned by hash below; the
//    hashes are checked by site/check_site.py, so editing a script without updating them fails.
//    One outside script is allowed: Cloudflare Web Analytics, which the saluca.com zone injects
//    into every page. Its beacon loads from static.cloudflareinsights.com and reports to
//    cloudflareinsights.com (Cristian, 2026-12-22: "Allow analytics").
const CSP = "default-src 'none'; img-src 'self'; font-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'sha256-iM0jW7coO7Zoco+wNVXpee7ZX5/whBD1VEQvr0bdUXs=' 'sha256-/rB0H4j4bzMrmgMR/ZE0rZtPGUtKPS4i9GpFdMUCIb0=' 'sha256-Hl8YZ4qApcb91UpWfIncqJlta/Suxc0s3Sa+eLNn0hA=' https://static.cloudflareinsights.com; connect-src 'self' https://cloudflareinsights.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const SECURITY = {
  "content-security-policy": CSP,
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  "strict-transport-security": "max-age=31536000",
};

export default {
  async fetch(request, env) {
    const res = await env.ASSETS.fetch(request);
    const headers = new Headers(res.headers);
    const ct = headers.get("content-type") || "";
    if (ct.startsWith("text/html") && !ct.includes("charset")) {
      headers.set("content-type", "text/html; charset=utf-8");
    }
    for (const [k, v] of Object.entries(SECURITY)) headers.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  },
};
