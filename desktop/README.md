# Vault Desktop Offline Sync (Tauri v2)

Cross-platform desktop sync foundation built with **Tauri v2** + a standalone, testable Rust sync engine (`sync-core`):

- **`desktop/sync-core`:** Pure Rust library crate backed by bundled SQLite (`rusqlite`):
  - Persistent `outbox` table for offline `PUT` / `DELETE` operations with `idempotency_key` and exponential retry backoff (capped at 300s).
  - Monotonic cursor tracking matching Vault's `GET /api/v1/sync/changes`.
  - Selective folder prefix filtering (`finance/`, `reports/`, etc.).
  - Conflict-copy planning (`name.conflict-<seq>.ext`) whenever a local offline edit diverges from remote updates or tombstones.
  - Strict path-traversal validation rejecting `..`, `.`, empty segments, and absolute paths.
- **`desktop/src-tauri`:** Tauri v2 application shell exposing typed IPC commands (`init_sync`, `get_status`, `set_selective_folders`, `queue_local_upload`).
- **`desktop/src`:** React + Vite + TypeScript status window.

## Testing

```bash
# Rust sync core unit tests
cargo test --manifest-path desktop/sync-core/Cargo.toml

# Frontend typecheck & build
cd desktop && npm ci && npm run typecheck && npm run build
```

Note: Building full native Tauri installers requires Rust (`cargo`) and platform WebView libraries (WebView2 on Windows, `webkit2gtk` on Linux).
