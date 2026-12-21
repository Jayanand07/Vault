package com.vault.node.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;

/**
 * Per-credential storage accounting row persisted in PostgreSQL.
 * {@code used_bytes} tracks committed {@code ACTIVE} versions (and single-object retained capacity);
 * {@code reserved_bytes} tracks in-flight {@code PENDING} / multipart bytes before commit or abort/rollback.
 */
@Entity
@Table(name = "credential_usage")
@Data
@NoArgsConstructor
public class CredentialUsage {

    @Id
    @Column(name = "credential_id", nullable = false, length = 128)
    private String credentialId;

    @Column(name = "used_bytes", nullable = false)
    private long usedBytes = 0L;

    @Column(name = "reserved_bytes", nullable = false)
    private long reservedBytes = 0L;

    @Column(name = "quota_bytes")
    private Long quotaBytes;

    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;

    @PrePersist
    protected void onCreate() {
        if (updatedAt == null) {
            updatedAt = OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
        }
    }
}
