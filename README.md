# Europa AI

Fast, private AI assistant by Europa Crest. Live: https://ai.europacrest.workers.dev/

## Structure
- `src/index.js` – Cloudflare Worker: `/api/chat` (SSE), `/api/health`, `/api/ad-event`, `/api/ad-stats`
- `public/` – frontend (`index.html`), `_headers` (CSP), `sw.js`, `manifest.webmanifest`, `ads.json`, `ads/`, `fonts/`

## Setup
1. Secrets (Cloudflare → Worker → Settings → Variables, type Secret): `GROQ_API_KEYS`, `TAVILY_API_KEYS` (comma-separated), `ADMIN_TOKEN` (any long random string).
2. KV: namespace `europa-ai-kv`, bound as `EUROPA_KV` in `wrangler.toml`. Used for daily limits and ad counters. If missing, the app still works with in-memory limits.
3. Font: put `InterVariable.ttf` in `public/fonts/`. Until then a system font is used.
4. Deploy: push to GitHub (connected Worker) or run `npx wrangler deploy`.

## Ads
Edit `public/ads.json`. Put images/logos in `public/ads/` (only `/ads/...` paths are allowed). Limits: headline 60, description 140, CTA 20 chars, max 12 keywords. Ads start after 10 messages and rotate formats (`card`, `banner`, `compact`). Matching happens on the device; chats are never sent for ads.

Stats: `GET /api/ad-stats` with header `Authorization: Bearer <ADMIN_TOKEN>`.

## Models
Edit IDs in the `MODELS` object at the top of `src/index.js`.

## Admin (needs ADMIN_TOKEN, header `Authorization: Bearer <token>`)
- `PUT /api/admin/announcement` body `{"text":"..."}` – top banner. `DELETE` removes it.
- `PUT /api/admin/ads` body = full ads.json – update ads without deploy. `DELETE` goes back to `public/ads.json`.
- `GET /api/admin/stats` – anonymous daily counts. `GET /api/ad-stats` – ad views/clicks.

## KV free plan
Writes are kept low: search cache uses the Cloudflare Cache API, the daily limit is saved every 5th message, stats are batched every 10 minutes.
