package com.vault.node.repository;

import com.vault.node.model.CredentialUsage;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface CredentialUsageRepository extends JpaRepository<CredentialUsage, String> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT c FROM CredentialUsage c WHERE c.credentialId = :credentialId")
    Optional<CredentialUsage> findByCredentialIdForUpdate(@Param("credentialId") String credentialId);
}
