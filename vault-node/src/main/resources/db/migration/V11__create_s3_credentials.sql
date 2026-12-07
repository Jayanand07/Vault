-- Encrypted S3 access key credentials for AWS SigV4 authentication
CREATE TABLE s3_credentials (
    access_key_id VARCHAR(64) PRIMARY KEY,
    secret_encrypted BYTEA NOT NULL,
    key_id VARCHAR(64) NOT NULL,
    name VARCHAR(255) NOT NULL,
    scopes TEXT[] NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE INDEX idx_s3_credentials_active ON s3_credentials(access_key_id) WHERE revoked_at IS NULL;
