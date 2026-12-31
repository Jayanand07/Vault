package com.vault.node.repository;

import com.vault.node.model.WebhookDelivery;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

public interface WebhookDeliveryRepository extends JpaRepository<WebhookDelivery, UUID> {
    List<WebhookDelivery> findByWebhookIdOrderByCreatedAtDesc(UUID webhookId, Pageable pageable);

    List<WebhookDelivery> findByStatusAndNextAttemptAtLessThanEqualOrderByNextAttemptAtAsc(
            String status, OffsetDateTime now, Pageable pageable);

    @Query("SELECT d FROM WebhookDelivery d "
            + "WHERE (d.status = 'PENDING' AND d.nextAttemptAt <= :now) "
            + "OR (d.status = 'SENDING' AND d.nextAttemptAt <= :now) "
            + "ORDER BY d.nextAttemptAt ASC")
    List<WebhookDelivery> findDueForDispatch(@Param("now") OffsetDateTime now, Pageable pageable);

    @Modifying
    @Query("UPDATE WebhookDelivery d SET d.status = 'SENDING', d.nextAttemptAt = :leaseUntil "
            + "WHERE d.id = :id AND (d.status = 'PENDING' OR (d.status = 'SENDING' AND d.nextAttemptAt <= :now))")
    int tryClaimForDispatch(
            @Param("id") UUID id,
            @Param("now") OffsetDateTime now,
            @Param("leaseUntil") OffsetDateTime leaseUntil);
}
