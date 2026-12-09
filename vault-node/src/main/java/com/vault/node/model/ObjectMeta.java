package com.vault.node.model;

import com.vault.common.model.DurabilityTier;
import com.vault.common.model.ObjectStatus;
import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.domain.Persistable;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;

@Entity
@Table(name = "objects")
@IdClass(ObjectMetaId.class)
@Data
@NoArgsConstructor
public class ObjectMeta implements Persistable<ObjectMetaId> {
    @Id
    private String objectId;

    @Id
    private Long version;

    @Column(nullable = false)
    private Long sizeBytes;

    @Column(nullable = false, length = 64)
    private String checksumSha256;

    private String contentType = "application/octet-stream";

    @Enumerated(EnumType.STRING)
    private DurabilityTier durabilityTier = DurabilityTier.STANDARD;

    @Column(nullable = false)
    private Long term;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ObjectStatus status = ObjectStatus.PENDING;

    private OffsetDateTime createdAt;

    @Column(name = "etag", length = 128)
    private String etag;

    @Column(name = "chunk_size")
    private Long chunkSize;

    @Column(name = "chunk_count")
    private Integer chunkCount;

    @Column(name = "owner_credential_id", length = 128)
    private String ownerCredentialId;

    @Column(name = "quota_reserved_bytes")
    private Long quotaReservedBytes = 0L;

    public long safeQuotaReservedBytes() {
        return quotaReservedBytes != null ? quotaReservedBytes : 0L;
    }

    @Column(name = "metadata_hmac", length = 64)
    private String metadataHmac;

    @Column(name = "metadata_hmac_key_id", length = 64)
    private String metadataHmacKeyId;

    public boolean isChunked() {
        return chunkCount != null && chunkCount >= 1 && chunkSize != null;
    }

    @Transient
    private boolean newRecord = false;

    @Override
    public ObjectMetaId getId() {
        return new ObjectMetaId(objectId, version);
    }

    @Override
    public boolean isNew() {
        return newRecord;
    }

    public void markNew() {
        this.newRecord = true;
    }

    @PostLoad
    @PostPersist
    void markPersisted() {
        this.newRecord = false;
    }

    @PrePersist
    protected void onCreate() {
        normalizeCreatedAt();
    }

    /**
     * Ensures {@code createdAt} is initialized and normalized to UTC microsecond precision
     * matching PostgreSQL {@code TIMESTAMPTZ} storage so signed canonical bytes are stable across round-trips.
     */
    public void normalizeCreatedAt() {
        if (createdAt == null) {
            createdAt = OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
        } else {
            createdAt = createdAt.withOffsetSameInstant(ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
        }
    }
}
