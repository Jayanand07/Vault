-- V16: P1 operational indexes for GC/prefix/replica/multipart scans and unbounded chunk_indices

CREATE INDEX IF NOT EXISTS idx_objects_active_created_at
    ON objects (created_at)
    WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_objects_pending_created_at
    ON objects (created_at)
    WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_objects_object_id_pattern
    ON objects (object_id varchar_pattern_ops);

CREATE INDEX IF NOT EXISTS idx_objects_hmac_key_id
    ON objects (metadata_hmac_key_id)
    WHERE metadata_hmac_key_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_replicas_node_obj_ver
    ON replicas (node_id, object_id, version DESC);

CREATE INDEX IF NOT EXISTS idx_replicas_non_healthy
    ON replicas (status)
    WHERE status <> 'HEALTHY';

CREATE INDEX IF NOT EXISTS idx_multipart_uploads_obj_status
    ON multipart_uploads (object_id, status);

ALTER TABLE multipart_parts
    ALTER COLUMN chunk_indices TYPE TEXT;
