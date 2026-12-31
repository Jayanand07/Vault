package com.vault.node.repository;

import com.vault.node.model.ShareLink;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ShareLinkRepository extends JpaRepository<ShareLink, UUID> {

    Optional<ShareLink> findByTokenHash(String tokenHash);

    List<ShareLink> findByObjectIdOrderByCreatedAtDesc(String objectId);

    @Modifying
    @Query("UPDATE ShareLink s SET s.downloadCount = s.downloadCount + 1 "
            + "WHERE s.id = :id AND s.revokedAt IS NULL AND s.expiresAt > :now "
            + "AND (s.maxDownloads IS NULL OR s.downloadCount < s.maxDownloads)")
    int tryIncrementDownloadCount(@Param("id") UUID id, @Param("now") OffsetDateTime now);
}
