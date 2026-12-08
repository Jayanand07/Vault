-- V14: Chunked object storage + chunk replica tracking + multipart chunk metadata

ALTER TABLE objects
    ADD COLUMN IF NOT EXISTS chunk_size BIGINT,
    ADD COLUMN IF NOT EXISTS chunk_count INTEGER;

CREATE TABLE IF NOT EXISTS object_chunks (
    object_id    VARCHAR(512) NOT NULL,
    version      BIGINT NOT NULL,
    chunk_index  INTEGER NOT NULL,
    size_bytes   BIGINT NOT NULL,
    sha256       VARCHAR(64) NOT NULL,
    chunk_order  INTEGER,
    PRIMARY KEY (object_id, version, chunk_index),
    FOREIGN KEY (object_id, version) REFERENCES objects(object_id, version) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_object_chunks_order
    ON object_chunks(object_id, version, COALESCE(chunk_order, chunk_index));

CREATE TABLE IF NOT EXISTS object_chunk_replicas (
    object_id        VARCHAR(512) NOT NULL,
    version          BIGINT NOT NULL,
    chunk_index      INTEGER NOT NULL,
    node_id          UUID NOT NULL REFERENCES nodes(node_id),
    checksum_sha256  VARCHAR(64) NOT NULL,
    status           VARCHAR(20) NOT NULL DEFAULT 'HEALTHY',
    verified_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (object_id, version, chunk_index, node_id),
    FOREIGN KEY (object_id, version, chunk_index)
        REFERENCES object_chunks(object_id, version, chunk_index) ON DELETE CASCADE,
    CHECK (status IN ('HEALTHY', 'CORRUPT', 'MISSING', 'REPAIRING'))
);

CREATE INDEX IF NOT EXISTS idx_object_chunk_replicas_node
    ON object_chunk_replicas(node_id);

ALTER TABLE multipart_uploads
    ADD COLUMN IF NOT EXISTS version BIGINT,
    ADD COLUMN IF NOT EXISTS term BIGINT,
    ADD COLUMN IF NOT EXISTS next_chunk_index INTEGER NOT NULL DEFAULT 0;

ALTER TABLE multipart_parts
    ADD COLUMN IF NOT EXISTS chunk_indices VARCHAR(4096);
