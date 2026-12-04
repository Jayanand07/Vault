-- =============================================
-- Migration V8: Object Metadata HMAC Integrity Protection
-- Adds nullable signature and key-version columns so existing
-- rows are preserved for verified-baseline rollout and backfill.
-- =============================================
ALTER TABLE objects
    ADD COLUMN metadata_hmac VARCHAR(64),
    ADD COLUMN metadata_hmac_key_id VARCHAR(64);

-- Supports auditing and batch backfilling of legacy unsigned rows
CREATE INDEX idx_objects_unsigned_metadata
    ON objects(object_id, version)
    WHERE metadata_hmac IS NULL;

