// APILab Worker: serves the static UI (Workers Assets), password auth,
// SSRF-guarded API proxy, and optional KV state sync. Free tier friendly.
const COOKIE = "apilab_session";
const SESSION_DAYS = 30;

export function isPrivateIP(ip) {
  if (!ip) return true;
  ip = ip.toLowerCase().replace(/^\[|\]$/g, "");
  if (ip.includes(":")) { // IPv6
    if (ip === "::1" || ip === "::") return true;
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) return true; // link-local
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // unique local
    if (ip.startsWith("::ffff:")) return isPrivateIP(ip.slice(7));
    return false;
  }
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT incl. Tailscale 100.64/10
  if (a >= 224) return true; // multicast/reserved
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  return false;
}

export function guardURL(raw) {
  let u;
  try { u = new URL(raw); } catch { return { ok: false, error: "Invalid URL" }; }
  if (!["http:", "https:"].includes(u.protocol)) return { ok: false, error: "Only http/https allowed" };
  const host = u.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
      host.endsWith(".internal") || host.endsWith(".home") || host.endsWith(".lan") ||
      !host.includes(".")) return { ok: false, error: "Blocked: local/internal hostname" };
  if (/^[\d.]+$/.test(host) || host.includes(":")) {
    if (isPrivateIP(host)) return { ok: false, error: "Blocked: private/reserved IP" };
  }
  if (u.username || u.password) return { ok: false, error: "Credentials in URL not allowed" };
  return { ok: true, url: u };
}

async function sha256hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function sessionToken(env) {
  const secret = env.SESSION_SECRET || (await passwordHash(env)) || "unset";
  return sha256hex("apilab:" + secret);
}
async function passwordHash(env) {
  if (env.APP_PASSWORD_HASH) return env.APP_PASSWORD_HASH.toLowerCase();
  if (env.KV) return (await env.KV.get("password_hash")) || null;
  return null;
}
async function authed(req, env) {
  const hash = await passwordHash(env);
  if (!hash) return false;
  const cookie = req.headers.get("cookie") || "";
  const m = cookie.match(new RegExp(COOKIE + "=([a-f0-9]{64})"));
  if (!m) return false;
  return timingSafeEq(m[1], await sessionToken(env));
}
function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...extra } });
}

async function handleProxy(req, env) {
  const body = await req.json().catch(() => null);
  if (!body || !body.url) return json({ error: "url required" }, 400);
  const method = (body.method || "GET").toUpperCase();
  if (!["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"].includes(method))
    return json({ error: "method not allowed" }, 400);
  let target = body.url;
  const headers = {};
  for (const [k, v] of Object.entries(body.headers || {})) {
    if (/^(host|cookie|content-length|cf-|x-forwarded)/i.test(k)) continue;
    headers[k] = String(v);
  }
  let payload;
  if (body.bodyBase64) payload = Uint8Array.from(atob(body.bodyBase64), (c) => c.charCodeAt(0));
  else if (body.body != null && method !== "GET" && method !== "HEAD") payload = String(body.body);
  const started = Date.now();
  for (let hop = 0; hop <= 5; hop++) {
    const g = guardURL(target);
    if (!g.ok) return json({ error: g.error }, 403);
    let resp;
    try {
      resp = await fetch(g.url.toString(), {
        method: hop === 0 ? method : "GET",
        headers, body: hop === 0 ? payload : undefined, redirect: "manual",
      });
    } catch (e) { return json({ error: "Fetch failed: " + e.message }, 502); }
    if ([301,302,303,307,308].includes(resp.status) && resp.headers.get("location")) {
      target = new URL(resp.headers.get("location"), g.url).toString();
      if (hop === 5) return json({ error: "Too many redirects" }, 502);
      continue;
    }
    const buf = await resp.arrayBuffer();
    const text = new TextDecoder().decode(buf.slice(0, 2_000_000));
    const rh = {}; resp.headers.forEach((v, k) => { rh[k] = v; });
    return json({ status: resp.status, statusText: resp.statusText, headers: rh,
      body: text, size: buf.byteLength, timeMs: Date.now() - started, finalUrl: g.url.toString() });
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (path === "/api/me") {
      const hash = await passwordHash(env);
      return json({ server: true, setupNeeded: !hash, authed: await authed(req, env), kv: !!env.KV });
    }
    if (path === "/api/setup" && req.method === "POST") {
      if (await passwordHash(env)) return json({ error: "Already set up" }, 409);
      if (!env.KV) return json({ error: "Set APP_PASSWORD_HASH secret or bind KV" }, 501);
      const { password } = await req.json().catch(() => ({}));
      if (!password || password.length < 8) return json({ error: "Password must be 8+ characters" }, 400);
      await env.KV.put("password_hash", await sha256hex("apilab-pw:" + password));
      return json({ ok: true });
    }
    if (path === "/api/login" && req.method === "POST") {
      const hash = await passwordHash(env);
      if (!hash) return json({ error: "Not set up yet" }, 409);
      const { password } = await req.json().catch(() => ({}));
      const given = env.APP_PASSWORD_HASH
        ? await sha256hex(password || "")
        : await sha256hex("apilab-pw:" + (password || ""));
      if (!timingSafeEq(given, hash)) return json({ error: "Wrong password" }, 401);
      const token = await sessionToken(env);
      return json({ ok: true }, 200, { "set-cookie":
        `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}` });
    }
    if (path === "/api/logout" && req.method === "POST") {
      return json({ ok: true }, 200, { "set-cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
    }
    if (path.startsWith("/api/")) {
      if (!(await authed(req, env))) return json({ error: "Login required" }, 401);
      if (path === "/api/proxy" && req.method === "POST") return handleProxy(req, env);
      if (path === "/api/state" && env.KV) {
        if (req.method === "GET") return json({ state: await env.KV.get("state", "json") });
        if (req.method === "PUT") { await env.KV.put("state", JSON.stringify(await req.json())); return json({ ok: true }); }
      }
      return json({ error: "Not found" }, 404);
    }
    return env.ASSETS.fetch(req);
  },
};
