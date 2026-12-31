package com.vault.node.repository;

import com.vault.node.model.Webhook;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface WebhookRepository extends JpaRepository<Webhook, UUID> {
    List<Webhook> findAllByOrderByCreatedAtDesc();

    List<Webhook> findByEnabledTrue();
}
