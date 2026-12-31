-- V19: Per-tenant CMEK/BYOK key alias and signed webhooks with persistent delivery retries.

ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS kms_key_alias VARCHAR(255);

CREATE TABLE IF NOT EXISTS webhooks (
    id                UUID PRIMARY KEY,
    tenant_id         UUID,
    name              VARCHAR(128) NOT NULL,
    target_url        VARCHAR(1024) NOT NULL,
    secret_encrypted  BYTEA NOT NULL,
    secret_key_id     VARCHAR(64) NOT NULL,
    events            TEXT[] NOT NULL,
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhooks_enabled
    ON webhooks (enabled);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id                UUID PRIMARY KEY,
    webhook_id        UUID NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type        VARCHAR(64) NOT NULL,
    payload_json      TEXT NOT NULL,
    status            VARCHAR(16) NOT NULL DEFAULT 'PENDING',
    attempts          INTEGER NOT NULL DEFAULT 0,
    next_attempt_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_http_status  INTEGER,
    last_error        VARCHAR(512),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
    ON webhook_deliveries (status, next_attempt_at);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook
    ON webhook_deliveries (webhook_id, created_at DESC);
