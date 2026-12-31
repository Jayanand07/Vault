# Vault Unified Web App (`/app` + `/admin`)

React + Vite + TypeScript + Tailwind CSS interface for **Vault Cloud**:

- **`#/app` (Drive Workspace):** drag-and-drop uploads with `X-Idempotency-Key` and durability tier selection, escaped search across keys & JSON metadata, folder prefix navigation, authenticated downloads, version history & Trash restore, custom JSON metadata editor, WORM retention / legal hold controls, expiring/password-protected/capped share link creation & revocation, and monotonic `/api/v1/sync/changes` delta feed.
- **`#/admin` (Operations & Admin Console):** cluster leader/term/quorum cards, host SSD capacity bars, tenant registry, API keys & S3 credentials (one-time secret reveal), bucket soft-delete retention & lifecycle rules, and append-only audit log viewer.

## Local Development

```bash
cd web
npm install
npm run dev
```

Vite proxies `/api`, `/s/`, and `/s3` to `http://127.0.0.1:8081` so you can authenticate using `X-API-Key` or a Supabase/OIDC `Bearer` JWT stored in `sessionStorage` only (cleared when the browser tab closes).

## Production Build

```bash
npm ci
npm run typecheck
npm run build
```

Serve `dist/` behind your TLS reverse proxy (Caddy/nginx) alongside Vault's API routes on the same origin.
