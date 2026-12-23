package com.vault.node.service;

import com.vault.node.model.AuditEvent;
import com.vault.node.repository.AuditEventRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.OffsetDateTime;
import java.util.List;

/**
 * Append-only security and administrative audit trail backed by {@code audit_events}.
 * Records never store plaintext secrets or API keys.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class AuditEventService {

    private final AuditEventRepository auditEventRepository;

    @Autowired(required = false)
    private PlatformTransactionManager transactionManager;

    public void record(
            String actorId,
            String action,
            String resourceType,
            String resourceId,
            String outcome,
            String detail) {
        try {
            AuditEvent event = new AuditEvent();
            event.setEventTime(OffsetDateTime.now());
            event.setActorId(truncate(actorId, 128));
            event.setAction(truncate(action != null ? action : "UNKNOWN", 64));
            event.setResourceType(truncate(resourceType != null ? resourceType : "UNKNOWN", 64));
            event.setResourceId(truncate(resourceId, 512));
            event.setOutcome(truncate(outcome != null ? outcome : "UNKNOWN", 16));
            event.setRequestId(truncate(MDC.get("requestId"), 128));
            event.setDetail(truncate(detail, 512));

            if (transactionManager != null) {
                TransactionTemplate tx = new TransactionTemplate(transactionManager);
                tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
                tx.executeWithoutResult(status -> auditEventRepository.saveAndFlush(event));
            } else {
                auditEventRepository.save(event);
            }
        } catch (Exception e) {
            // Audit persistence failure must not mask or roll back already-committed operations
            log.warn("Failed persisting audit event action={} resource={}/{}: {}",
                    action, resourceType, resourceId, e.getMessage());
        }
    }

    @Transactional(readOnly = true)
    public List<AuditEvent> listRecent(Long beforeId, String action, int limit) {
        int clamped = Math.max(1, Math.min(limit, 200));
        PageRequest page = PageRequest.of(0, clamped);
        boolean hasAction = action != null && !action.isBlank();
        if (hasAction && beforeId != null) {
            return auditEventRepository.findByActionAndIdLessThanOrderByIdDesc(action.trim(), beforeId, page);
        }
        if (hasAction) {
            return auditEventRepository.findByActionOrderByIdDesc(action.trim(), page);
        }
        if (beforeId != null) {
            return auditEventRepository.findByIdLessThanOrderByIdDesc(beforeId, page);
        }
        return auditEventRepository.findAllByOrderByIdDesc(page);
    }

    private static String truncate(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
