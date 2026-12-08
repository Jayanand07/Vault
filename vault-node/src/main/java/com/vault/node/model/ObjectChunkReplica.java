package com.vault.node.model;

import com.vault.common.model.ReplicaStatus;
import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.OffsetDateTime;
import java.util.UUID;

@Entity
@Table(name = "object_chunk_replicas")
@IdClass(ObjectChunkReplicaId.class)
@Data
@NoArgsConstructor
public class ObjectChunkReplica {

    @Id
    @Column(name = "object_id", nullable = false, length = 512)
    private String objectId;

    @Id
    @Column(name = "version", nullable = false)
    private Long version;

    @Id
    @Column(name = "chunk_index", nullable = false)
    private Integer chunkIndex;

    @Id
    @Column(name = "node_id", nullable = false)
    private UUID nodeId;

    @Column(name = "checksum_sha256", nullable = false, length = 64)
    private String checksumSha256;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private ReplicaStatus status = ReplicaStatus.HEALTHY;

    @Column(name = "verified_at")
    private OffsetDateTime verifiedAt;

    @Column(name = "created_at")
    private OffsetDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        if (createdAt == null) {
            createdAt = OffsetDateTime.now();
        }
        if (verifiedAt == null) {
            verifiedAt = OffsetDateTime.now();
        }
    }
}
