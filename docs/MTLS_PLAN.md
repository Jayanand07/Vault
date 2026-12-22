# Internal Cluster mTLS Architecture & Migration Plan

## 1. Current Baseline (Phase 0.9)
- Internal endpoints (`/internal/heartbeat`, `/internal/replicate`, `/internal/repair-push`, `/internal/objects`, `/internal/gc`) are isolated on an unpublished connector (`VAULT_INTERNAL_PORT=8090`) bound to the Docker `internal: true` network (`vault-internal`).
- Node-to-node requests authenticate via constant-time comparison (`MessageDigest.isEqual`) against `VAULT_NODE_SECRET` (`vault.cluster.node-secret`) with zero plaintext default outside the explicit `dev` profile.
- **Zero-downtime secret rotation:** Nodes accept both the primary secret (`VAULT_NODE_SECRET`) and comma-separated previous secrets (`VAULT_NODE_SECRET_PREVIOUS` / `vault.cluster.previous-node-secrets`).
  1. Stage 1: Set `VAULT_NODE_SECRET_PREVIOUS=<new_secret>` alongside `VAULT_NODE_SECRET=<old_secret>` and roll nodes.
  2. Stage 2: Swap to `VAULT_NODE_SECRET=<new_secret>` and `VAULT_NODE_SECRET_PREVIOUS=<old_secret>`, then roll nodes so outbound traffic uses `<new_secret>` while un-updated peers remain accepted.
  3. Stage 3: Remove `<old_secret>` from `VAULT_NODE_SECRET_PREVIOUS` once rollout completes.

## 2. Why Mutual TLS (mTLS) Next
Shared symmetric secrets prove cluster membership, not per-node identity or transport confidentiality:
- Any compromised peer holding the shared secret can impersonate any other node ID on `/internal/*`.
- Traffic inside private networks remains unencrypted without transport-layer TLS.

## 3. Target mTLS Design on `VAULT_INTERNAL_PORT`
1. **Cluster Internal CA & PKI:**
   - Provision an offline root CA and short-lived intermediate CA (e.g., Vault PKI / SPIFFE / cert-manager) issuing per-node X.509 certificates (`validity <= 24h–7d`).
   - Encode node identity in SANs: `DNS:vault-node-<n>` and `URI:spiffe://vault.internal/node/<node_uuid>`.
2. **Tomcat Internal Connector (`InternalPortConfig`):**
   - Configure TLS + `clientAuth=NEED` on the internal port (`8090`), trusting only the internal cluster CA truststore while keeping client ports (`8080`) behind edge TLS termination.
   - Bind peer principal verification in `InternalEndpointFilter` / interceptor: confirm presented certificate SAN matches registered node address / `nodeId` for destructive or fencing operations.
3. **Internal WebClient (`WebClientConfig`):**
   - Configure Reactor Netty `HttpClient` with `SslContextBuilder.forClient()` loading the node's own keystore (hot-reloaded on cert renewal) and internal CA truststore.
4. **Phased Zero-Downtime Cutover:**
   - Phase A (`WANT` + header): Enable TLS on internal port with `VAULT_INTERNAL_MTLS_ENABLED=true` and `VAULT_INTERNAL_MTLS_CLIENT_AUTH=want` alongside `X-Vault-Node-Secret`.
   - Phase B (`NEED` + header): Flip `VAULT_INTERNAL_MTLS_CLIENT_AUTH=need` once all nodes (and Prometheus scrapers) present valid SAN certificates; monitor `vault_internal_mtls_handshakes_total`.
   - Phase C (`mTLS` only): Deprecate and remove shared `X-Vault-Node-Secret` once peer identity binding is verified in production.

## 4. Implementation Status (Opt-In Support Available)
- Implemented via `InternalTlsConfig`, `InternalPortConfig`, `InternalEndpointFilter`, `WebClientConfig`, `S3LeaderForwarder`, and `ProductionSafetyCheck`:
  - Generate local/test CA + node PKCS12 keystores using `scripts/gen_internal_mtls_certs.sh` (stores under gitignored `secrets/mtls/`).
  - Set `VAULT_INTERNAL_MTLS_ENABLED=true`, `VAULT_INTERNAL_MTLS_KEY_STORE`, `VAULT_INTERNAL_MTLS_KEY_STORE_PASSWORD`, `VAULT_INTERNAL_MTLS_TRUST_STORE`, and `VAULT_INTERNAL_MTLS_TRUST_STORE_PASSWORD`.
  - Optional strict guard: `VAULT_INTERNAL_MTLS_REQUIRED=true` fails startup outside `dev` if mTLS is disabled.
  - Note: When `client-auth=need`, configure Prometheus `tls_config` with a scraper client certificate signed by the internal CA, or run Phase A with `client-auth=want` while migrating scrapers.
