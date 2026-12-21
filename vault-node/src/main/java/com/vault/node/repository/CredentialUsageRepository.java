package com.vault.node.repository;

import com.vault.node.model.CredentialUsage;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.OffsetDateTime;
import java.util.Optional;

@Repository
public interface CredentialUsageRepository extends JpaRepository<CredentialUsage, String> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT c FROM CredentialUsage c WHERE c.credentialId = :credentialId")
    Optional<CredentialUsage> findByCredentialIdForUpdate(@Param("credentialId") String credentialId);

    @Modifying
    @Query(value = """
            INSERT INTO credential_usage (credential_id, used_bytes, reserved_bytes, updated_at)
            VALUES (:credentialId, 0, 0, :now)
            ON CONFLICT (credential_id) DO NOTHING
            """, nativeQuery = true)
    int insertIfAbsentPostgres(
            @Param("credentialId") String credentialId,
            @Param("now") OffsetDateTime now);

    @Modifying
    @Query(value = """
            MERGE INTO credential_usage t
            USING (SELECT CAST(:credentialId AS VARCHAR(255)) AS credential_id,
                          CAST(:now AS TIMESTAMP WITH TIME ZONE) AS updated_at) s
            ON t.credential_id = s.credential_id
            WHEN NOT MATCHED THEN
                INSERT (credential_id, used_bytes, reserved_bytes, updated_at)
                VALUES (s.credential_id, 0, 0, s.updated_at)
            """, nativeQuery = true)
    int insertIfAbsentMerge(
            @Param("credentialId") String credentialId,
            @Param("now") OffsetDateTime now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE CredentialUsage c
            SET c.reservedBytes = c.reservedBytes + :deltaBytes,
                c.updatedAt = :now
            WHERE c.credentialId = :credentialId
              AND (
                (c.quotaBytes IS NOT NULL AND (c.quotaBytes <= 0 OR c.usedBytes + c.reservedBytes + :deltaBytes <= c.quotaBytes))
                OR
                (c.quotaBytes IS NULL AND (:defaultQuota <= 0 OR c.usedBytes + c.reservedBytes + :deltaBytes <= :defaultQuota))
              )
            """)
    int tryReserveBytes(
            @Param("credentialId") String credentialId,
            @Param("deltaBytes") long deltaBytes,
            @Param("defaultQuota") long defaultQuota,
            @Param("now") OffsetDateTime now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE CredentialUsage c
            SET c.usedBytes = c.usedBytes + :committedBytes,
                c.reservedBytes = CASE WHEN c.reservedBytes > :reservedBytes THEN c.reservedBytes - :reservedBytes ELSE 0L END,
                c.updatedAt = :now
            WHERE c.credentialId = :credentialId
              AND (
                (c.quotaBytes IS NOT NULL AND (
                    c.quotaBytes <= 0 OR
                    c.usedBytes + (CASE WHEN c.reservedBytes > :reservedBytes THEN c.reservedBytes - :reservedBytes ELSE 0L END) + :committedBytes <= c.quotaBytes
                ))
                OR
                (c.quotaBytes IS NULL AND (
                    :defaultQuota <= 0 OR
                    c.usedBytes + (CASE WHEN c.reservedBytes > :reservedBytes THEN c.reservedBytes - :reservedBytes ELSE 0L END) + :committedBytes <= :defaultQuota
                ))
              )
            """)
    int tryCommitUsage(
            @Param("credentialId") String credentialId,
            @Param("reservedBytes") long reservedBytes,
            @Param("committedBytes") long committedBytes,
            @Param("defaultQuota") long defaultQuota,
            @Param("now") OffsetDateTime now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE CredentialUsage c
            SET c.reservedBytes = CASE WHEN c.reservedBytes > :deltaBytes THEN c.reservedBytes - :deltaBytes ELSE 0L END,
                c.updatedAt = :now
            WHERE c.credentialId = :credentialId
            """)
    int releaseReservedBytes(
            @Param("credentialId") String credentialId,
            @Param("deltaBytes") long deltaBytes,
            @Param("now") OffsetDateTime now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE CredentialUsage c
            SET c.usedBytes = CASE WHEN c.usedBytes > :deltaBytes THEN c.usedBytes - :deltaBytes ELSE 0L END,
                c.updatedAt = :now
            WHERE c.credentialId = :credentialId
            """)
    int releaseUsedBytes(
            @Param("credentialId") String credentialId,
            @Param("deltaBytes") long deltaBytes,
            @Param("now") OffsetDateTime now);
}
