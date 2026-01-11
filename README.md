# Browser Proxy Service

Standalone reverse proxy for the ps_phone browser app.

## Quick Start

1) Install deps

```
npm install
```

2) Start

```
npm start
```

## Configuration

- `PORT` or `PHONE_BROWSER_PROXY_PORT` (default: 8787)
- `PHONE_BROWSER_PROXY_PUBLIC_URL` (optional, public base URL used in rewrites)
- `PHONE_BROWSER_PROXY_BASE_PATH` (optional, path prefix if hosted behind a reverse proxy)
- `PHONE_BROWSER_PROXY_TIMEOUT_MS` (default: 10000)
- `PHONE_BROWSER_PROXY_MAX_REDIRECTS` (default: 5)
- `PHONE_BROWSER_PROXY_HTML_MAX_BYTES` (default: 1200000)
- `PHONE_BROWSER_PROXY_RESOURCE_MAX_BYTES` (default: 12000000)
- `PHONE_BROWSER_PROXY_BODY_MAX_BYTES` (default: 64000)
- `PHONE_BROWSER_PROXY_HTML_CACHE_TTL` (default: 120 seconds)
- `PHONE_BROWSER_PROXY_COOKIE_TTL` (default: 1800 seconds)
- `PHONE_BROWSER_PROXY_COOKIE_MAX` (default: 200)
- `PHONE_BROWSER_PROXY_MEMORY_CACHE_MAX` (default: 200)
- `PHONE_BROWSER_PROXY_MEMORY_COOKIE_MAX` (default: 200)
- `PHONE_BROWSER_PROXY_USER_AGENT` (default: iPhone Safari)
- `PHONE_BROWSER_PROXY_REDIS_URL` or `REDIS_URL` (optional, enable Redis)

## UI Integration

- Set `VITE_PHONE_BROWSER_PROXY_BASE_URL` in the phone UI build environment.
- Example (public URL without base path):
  - `VITE_PHONE_BROWSER_PROXY_BASE_URL=https://proxy.example.com`
- Example (proxy behind a base path):
  - `PHONE_BROWSER_PROXY_BASE_PATH=/browser-proxy`
  - `VITE_PHONE_BROWSER_PROXY_BASE_URL=https://proxy.example.com/browser-proxy`

## Endpoints

- `GET /p/<encodedUrl>`: fetch HTML, rewrite to proxy, injects navigation script.
- `POST /p/<encodedUrl>`: proxy form posts (x-www-form-urlencoded / text/plain).
- `GET /r/<encodedUrl>`: stream assets and video (Range supported).

## Notes

- SSRF protection blocks localhost/private IPs.
- Cookies are stored per `sid` query param (set by the UI for non-private tabs).
- Private tabs omit `sid`, so no cookie storage/caching.
