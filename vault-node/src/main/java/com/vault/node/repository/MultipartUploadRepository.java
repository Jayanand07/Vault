package com.vault.node.repository;

import com.vault.node.model.MultipartUpload;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;

public interface MultipartUploadRepository extends JpaRepository<MultipartUpload, String> {

    List<MultipartUpload> findByStatusAndUpdatedAtBefore(String status, OffsetDateTime cutoff);

    boolean existsByObjectIdAndVersionAndStatus(String objectId, Long version, String status);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT u FROM MultipartUpload u WHERE u.uploadId = :uploadId")
    Optional<MultipartUpload> findByUploadIdForUpdate(@Param("uploadId") String uploadId);

    @org.springframework.data.jpa.repository.Modifying
    @Query("UPDATE MultipartUpload u SET u.updatedAt = :updatedAt WHERE u.uploadId = :uploadId")
    void touchUpdatedAt(@Param("uploadId") String uploadId, @Param("updatedAt") OffsetDateTime updatedAt);
}
