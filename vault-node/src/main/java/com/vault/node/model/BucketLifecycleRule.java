package com.vault.node.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.OffsetDateTime;
import java.util.UUID;

@Entity
@Table(name = "bucket_lifecycle_rules")
@Data
@NoArgsConstructor
public class BucketLifecycleRule {

    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "bucket_name", nullable = false, length = 63)
    private String bucketName;

    @Column(name = "prefix", nullable = false, length = 512)
    private String prefix = "";

    @Column(name = "expire_after_days")
    private Integer expireAfterDays;

    @Column(name = "keep_last_versions")
    private Integer keepLastVersions;

    @Column(name = "enabled", nullable = false)
    private Boolean enabled = true;

    @Column(name = "created_at", nullable = false)
    private OffsetDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        if (id == null) {
            id = UUID.randomUUID();
        }
        if (createdAt == null) {
            createdAt = OffsetDateTime.now();
        }
    }
}
