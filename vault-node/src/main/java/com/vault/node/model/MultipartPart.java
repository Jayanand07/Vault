package com.vault.node.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.OffsetDateTime;

@Entity
@Table(name = "multipart_parts")
@IdClass(MultipartPartId.class)
@Data
@NoArgsConstructor
public class MultipartPart {

    @Id
    @Column(name = "upload_id", nullable = false, length = 64)
    private String uploadId;

    @Id
    @Column(name = "part_number", nullable = false)
    private Integer partNumber;

    @Column(name = "size_bytes", nullable = false)
    private Long sizeBytes;

    @Column(name = "etag", nullable = false, length = 64)
    private String etag;

    @Column(name = "sha256_hex", nullable = false, length = 64)
    private String sha256Hex;

    @Column(name = "chunk_indices", columnDefinition = "TEXT")
    private String chunkIndices;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        if (createdAt == null) {
            createdAt = OffsetDateTime.now();
        }
    }
}
