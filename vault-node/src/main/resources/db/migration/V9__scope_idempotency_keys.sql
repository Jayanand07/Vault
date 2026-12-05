-- Scope idempotency keys with request fingerprint and lease-based ownership
ALTER TABLE idempotency_keys
    ADD COLUMN fingerprint VARCHAR(64),
    ADD COLUMN owner_token VARCHAR(64),
    ADD COLUMN lease_expires_at TIMESTAMPTZ;

CREATE INDEX idx_idempotency_lease_expires
    ON idempotency_keys(lease_expires_at)
    WHERE status = 'IN_PROGRESS';
