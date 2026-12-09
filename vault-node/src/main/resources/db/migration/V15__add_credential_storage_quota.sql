-- Phase 2 hardening: per-credential PostgreSQL storage quota accounting
-- Tracks committed (used_bytes) and in-flight PENDING (reserved_bytes) storage per credential,
-- alongside retained-object ownership so aborts, FAILED rollbacks, and GC release quota deterministically.

CREATE TABLE IF NOT EXISTS credential_usage (
    credential_id  VARCHAR(128) PRIMARY KEY,
    used_bytes     BIGINT NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    reserved_bytes BIGINT NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    quota_bytes    BIGINT,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE objects
    ADD COLUMN IF NOT EXISTS owner_credential_id VARCHAR(128),
    ADD COLUMN IF NOT EXISTS quota_reserved_bytes BIGINT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_objects_owner_credential
    ON objects (owner_credential_id, status);

ALTER TABLE multipart_uploads
    ADD COLUMN IF NOT EXISTS owner_credential_id VARCHAR(128);
