package com.vault.node.repository;

import com.vault.node.model.Tenant;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TenantRepository extends JpaRepository<Tenant, UUID> {

    Optional<Tenant> findBySlug(String slug);

    List<Tenant> findAllByOrderByCreatedAtDesc();
}
