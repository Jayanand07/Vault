-- S3 Multipart upload sessions and staged part metadata
CREATE TABLE multipart_uploads (
    upload_id VARCHAR(64) PRIMARY KEY,
    object_id VARCHAR(512) NOT NULL,
    bucket VARCHAR(63) NOT NULL,
    content_type VARCHAR(255),
    status VARCHAR(20) NOT NULL DEFAULT 'IN_PROGRESS',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (status IN ('IN_PROGRESS', 'COMPLETED', 'ABORTED'))
);

CREATE INDEX idx_multipart_uploads_expiry
    ON multipart_uploads(status, updated_at)
    WHERE status = 'IN_PROGRESS';

CREATE TABLE multipart_parts (
    upload_id VARCHAR(64) NOT NULL REFERENCES multipart_uploads(upload_id) ON DELETE CASCADE,
    part_number INT NOT NULL,
    size_bytes BIGINT NOT NULL,
    etag VARCHAR(64) NOT NULL,
    sha256_hex VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (upload_id, part_number)
);
