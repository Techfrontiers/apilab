# APILab — personal API tester

Postman-style API tester for one person. Dark UI, mobile friendly.

Features: all HTTP methods, params/headers tables, body (JSON/raw/urlencoded/form-data+file),
auth (Bearer/Basic/API key), response viewer (status/time/size/headers/pretty JSON/search),
collections + folders (CRUD, duplicate, import/export incl. Postman Collection v2.1),
environments with `{{variables}}` and masked secrets, history with search/re-run,
tests/assertions, safe pre-request mini-DSL (no eval), extract response values to variables,
collection runner, code generation (curl/Python/fetch).

## Two modes

1. **Static (GitHub Pages, live now)** — UI only, requests go direct from the browser
   (target API must allow CORS), password gate is local to the browser, data in localStorage.
2. **Cloudflare Worker (full mode)** — server-side proxy (no CORS limits), SSRF guard
   (blocks localhost/private/Tailscale/metadata IPs, checked again on every redirect hop),
   real server password auth, optional KV state sync. Free tier is plenty for personal use.

## Deploy the Worker (free)

```bash
npm i -g wrangler
wrangler login
wrangler kv namespace create APILAB_KV   # paste the id into wrangler.toml, uncomment KV block
wrangler deploy
```

Then attach the custom domain `apilab.sydear.space` to the Worker in the Cloudflare
dashboard (Workers → apilab → Settings → Domains & Routes), replacing the GitHub Pages
CNAME. First visit asks you to set the password (stored as a hash in KV).

Alternative without KV: `wrangler secret put APP_PASSWORD_HASH` with the SHA-256 hex
of your password, then log in directly.

## Tests

```bash
node tests/worker.test.mjs
```
