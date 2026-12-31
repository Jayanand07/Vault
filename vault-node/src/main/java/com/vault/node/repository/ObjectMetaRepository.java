package com.vault.node.repository;

import com.vault.common.model.ObjectStatus;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface ObjectMetaRepository extends JpaRepository<ObjectMeta, ObjectMetaId> {
    @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
    @org.springframework.data.jpa.repository.Query("SELECT m FROM ObjectMeta m WHERE m.objectId = :objectId AND m.version = :version")
    Optional<ObjectMeta> findByObjectIdAndVersionForUpdate(
            @org.springframework.data.repository.query.Param("objectId") String objectId,
            @org.springframework.data.repository.query.Param("version") Long version);

    Optional<ObjectMeta> findFirstByObjectIdAndStatusInOrderByVersionDesc(String objectId, java.util.Collection<ObjectStatus> statuses);
    
    Optional<ObjectMeta> findFirstByObjectIdOrderByVersionDesc(String objectId);
    @org.springframework.data.jpa.repository.Query("SELECT m FROM ObjectMeta m WHERE m.version = (SELECT MAX(m2.version) FROM ObjectMeta m2 WHERE m2.objectId = m.objectId AND m2.status IN (com.vault.common.model.ObjectStatus.ACTIVE, com.vault.common.model.ObjectStatus.TOMBSTONED)) AND m.status = :status")
    java.util.List<ObjectMeta> findByStatusOnlyLatest(@org.springframework.data.repository.query.Param("status") ObjectStatus status);

    @org.springframework.data.jpa.repository.Query("SELECT m FROM ObjectMeta m WHERE m.objectId > :cursor AND m.version = (SELECT MAX(m2.version) FROM ObjectMeta m2 WHERE m2.objectId = m.objectId AND m2.status IN (com.vault.common.model.ObjectStatus.ACTIVE, com.vault.common.model.ObjectStatus.TOMBSTONED)) AND m.status = :status ORDER BY m.objectId ASC")
    java.util.List<ObjectMeta> findLatestByStatusAfterCursor(
            @org.springframework.data.repository.query.Param("status") ObjectStatus status,
            @org.springframework.data.repository.query.Param("cursor") String cursor,
            org.springframework.data.domain.Pageable pageable);
    
    @org.springframework.data.jpa.repository.Query("SELECT m FROM ObjectMeta m WHERE m.objectId LIKE CONCAT(:prefix, '%') ESCAPE '\\' AND m.version = (SELECT MAX(m2.version) FROM ObjectMeta m2 WHERE m2.objectId = m.objectId AND m2.status IN (com.vault.common.model.ObjectStatus.ACTIVE, com.vault.common.model.ObjectStatus.TOMBSTONED)) AND m.status = :status")
    org.springframework.data.domain.Page<ObjectMeta> findByObjectIdStartingWithAndStatusOnlyLatest(@org.springframework.data.repository.query.Param("prefix") String prefix, @org.springframework.data.repository.query.Param("status") ObjectStatus status, org.springframework.data.domain.Pageable pageable);

    @org.springframework.data.jpa.repository.Query("SELECT m FROM ObjectMeta m WHERE m.status = :pending AND m.createdAt < :pendingThreshold")
    java.util.List<ObjectMeta> findExpiredPendingVersions(
            @org.springframework.data.repository.query.Param("pending") ObjectStatus pending,
            @org.springframework.data.repository.query.Param("pendingThreshold") java.time.OffsetDateTime pendingThreshold);

    @org.springframework.data.jpa.repository.Query("SELECT m FROM ObjectMeta m WHERE (m.status = :tombstoned AND m.createdAt < :tombstoneThreshold) OR (m.status = :failed AND m.createdAt < :failedThreshold)")
    java.util.List<ObjectMeta> findGcCandidates(
            @org.springframework.data.repository.query.Param("tombstoned") ObjectStatus tombstoned,
            @org.springframework.data.repository.query.Param("failed") ObjectStatus failed,
            @org.springframework.data.repository.query.Param("tombstoneThreshold") java.time.OffsetDateTime tombstoneThreshold,
            @org.springframework.data.repository.query.Param("failedThreshold") java.time.OffsetDateTime failedThreshold);

    java.util.List<ObjectMeta> findByObjectId(String objectId);

    java.util.List<ObjectMeta> findByObjectIdOrderByVersionAsc(String objectId);

    java.util.List<ObjectMeta> findByObjectIdOrderByVersionDesc(String objectId);

    java.util.List<ObjectMeta> findByChangeSeqGreaterThanOrderByChangeSeqAsc(
            Long cursor,
            org.springframework.data.domain.Pageable pageable);

    @org.springframework.data.jpa.repository.Query(
            "SELECT m FROM ObjectMeta m WHERE m.status = :status "
                    + "AND m.version = (SELECT MAX(m2.version) FROM ObjectMeta m2 WHERE m2.objectId = m.objectId "
                    + "AND m2.status IN (com.vault.common.model.ObjectStatus.ACTIVE, com.vault.common.model.ObjectStatus.TOMBSTONED)) "
                    + "AND m.objectId LIKE CONCAT(:prefix, '%') ESCAPE '\\' "
                    + "AND (LOWER(m.objectId) LIKE LOWER(CONCAT('%', :query, '%')) ESCAPE '\\' "
                    + "OR (m.customMetadata IS NOT NULL AND LOWER(m.customMetadata) LIKE LOWER(CONCAT('%', :query, '%')) ESCAPE '\\')) "
                    + "ORDER BY m.objectId ASC")
    java.util.List<ObjectMeta> searchLatestByKeyOrMetadata(
            @org.springframework.data.repository.query.Param("status") ObjectStatus status,
            @org.springframework.data.repository.query.Param("prefix") String prefix,
            @org.springframework.data.repository.query.Param("query") String query,
            org.springframework.data.domain.Pageable pageable);

    @org.springframework.data.jpa.repository.Query("SELECT m FROM ObjectMeta m WHERE m.status = :active AND m.createdAt < :supersededThreshold AND m.version < (SELECT MAX(m2.version) FROM ObjectMeta m2 WHERE m2.objectId = m.objectId AND m2.status IN (:active, :tombstoned))")
    java.util.List<ObjectMeta> findSupersededActiveVersions(
            @org.springframework.data.repository.query.Param("active") ObjectStatus active,
            @org.springframework.data.repository.query.Param("tombstoned") ObjectStatus tombstoned,
            @org.springframework.data.repository.query.Param("supersededThreshold") java.time.OffsetDateTime supersededThreshold);

    org.springframework.data.domain.Page<ObjectMeta> findByMetadataHmacIsNullAndMetadataHmacKeyIdIsNull(
            org.springframework.data.domain.Pageable pageable);

    long countByMetadataHmacIsNullAndMetadataHmacKeyIdIsNull();

    org.springframework.data.domain.Page<ObjectMeta> findByMetadataHmacKeyId(
            String metadataHmacKeyId,
            org.springframework.data.domain.Pageable pageable);

    long countByMetadataHmacKeyId(String metadataHmacKeyId);

    @org.springframework.data.jpa.repository.Query(
            "SELECT COALESCE(SUM(m.sizeBytes), 0) FROM ObjectMeta m WHERE m.objectId = :objectId AND m.status IN :statuses")
    long sumSizeBytesByObjectIdAndStatusIn(
            @org.springframework.data.repository.query.Param("objectId") String objectId,
            @org.springframework.data.repository.query.Param("statuses") java.util.Collection<ObjectStatus> statuses);

    @org.springframework.data.jpa.repository.Query(
            "SELECT COALESCE(SUM(m.sizeBytes), 0) FROM ObjectMeta m WHERE m.objectId = :objectId AND m.status = :status")
    long sumSizeBytesByObjectIdAndStatus(
            @org.springframework.data.repository.query.Param("objectId") String objectId,
            @org.springframework.data.repository.query.Param("status") ObjectStatus status);
}
