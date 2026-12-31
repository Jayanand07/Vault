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
@Table(name = "s3_buckets")
@Data
@NoArgsConstructor
public class S3Bucket {

    @Id
    @Column(name = "name", nullable = false, length = 63)
    private String name;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @Column(name = "owner_credential_id", length = 128)
    private String ownerCredentialId;

    @Column(name = "tenant_id")
    private java.util.UUID tenantId;

    @Column(name = "soft_delete_retention_days")
    private Integer softDeleteRetentionDays;

    @PrePersist
    protected void onCreate() {
        if (createdAt == null) {
            createdAt = OffsetDateTime.now();
        }
    }
}
