package com.vault.probe;

import com.vault.node.model.ObjectMetaId;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;

/**
 * Minimal projection of {@code objects} matching V1..V6 columns, intentionally placed outside
 * {@code com.vault.node} so Spring Boot's default entity scan never loads it during runtime or
 * {@code @SpringBootTest} runs. Used solely by {@code PostgresSchemaMigrationIntegrationTest}
 * to verify Hibernate rejects V1..V6 {@code CHAR(64)}/{@code bpchar} {@code checksum_sha256}.
 */
@Entity
@Table(name = "objects")
@IdClass(ObjectMetaId.class)
public class PreV7ChecksumProbe {

    @Id
    private String objectId;

    @Id
    private Long version;

    @Column(name = "checksum_sha256", nullable = false, length = 64)
    private String checksumSha256;

    public PreV7ChecksumProbe() {}
}
