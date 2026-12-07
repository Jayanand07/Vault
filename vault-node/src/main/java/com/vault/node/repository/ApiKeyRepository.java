package com.vault.node.repository;

import com.vault.node.model.ApiKey;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

@Repository
public interface ApiKeyRepository extends JpaRepository<ApiKey, UUID> {

    List<ApiKey> findByRevokedAtIsNull();

    List<ApiKey> findAllByOrderByCreatedAtAsc();

    @Modifying
    @Transactional
    @Query("UPDATE ApiKey k SET k.lastUsedAt = :usedAt WHERE k.id = :id")
    void touchLastUsed(@Param("id") UUID id, @Param("usedAt") OffsetDateTime usedAt);
}
