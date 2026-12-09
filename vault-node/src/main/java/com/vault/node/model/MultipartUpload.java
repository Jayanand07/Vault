package com.vault.node.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.OffsetDateTime;

@Entity
@Table(name = "multipart_uploads")
@Data
@NoArgsConstructor
public class MultipartUpload {

    @Id
    @Column(name = "upload_id", nullable = false, length = 64)
    private String uploadId;

    @Column(name = "object_id", nullable = false, length = 512)
    private String objectId;

    @Column(name = "bucket", nullable = false, length = 63)
    private String bucket;

    @Column(name = "content_type", length = 255)
    private String contentType;

    @Column(name = "status", nullable = false, length = 20)
    private String status = "IN_PROGRESS";

    @Column(name = "version")
    private Long version;

    @Column(name = "term")
    private Long term;

    @Column(name = "next_chunk_index", nullable = false)
    private Integer nextChunkIndex = 0;

    @Column(name = "owner_credential_id", length = 128)
    private String ownerCredentialId;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        OffsetDateTime now = OffsetDateTime.now();
        if (createdAt == null) {
            createdAt = now;
        }
        if (updatedAt == null) {
            updatedAt = now;
        }
    }
}
