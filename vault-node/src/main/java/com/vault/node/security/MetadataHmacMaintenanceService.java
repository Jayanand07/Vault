package com.vault.node.security;

import com.vault.node.model.ObjectMeta;
import com.vault.node.repository.ObjectMetaRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/**
 * Explicit operator maintenance operations for signing verified-baseline legacy rows
 * and rotating metadata HMAC keys without invalidating existing rows.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class MetadataHmacMaintenanceService {

    private static final int DEFAULT_BATCH_SIZE = 200;

    private final ObjectMetaRepository objectMetaRepository;
    private final MetadataIntegrityService metadataIntegrityService;

    /**
     * Signs rows where both {@code metadata_hmac} and {@code metadata_hmac_key_id} are null.
     * Operators must verify the database baseline against physical replicas or trusted backups
     * before invoking this backfill.
     */
    @Transactional
    public long backfillUnsignedBaseline() {
        if (!metadataIntegrityService.isEnabled()) {
            throw new IllegalStateException("Cannot backfill metadata HMACs when vault.security.metadata-hmac.enabled=false");
        }
        log.warn("Starting explicit metadata HMAC backfill for unsigned legacy rows using keyId='{}'. "
                        + "This establishes integrity protection from this verified baseline forward; "
                        + "it does not retroactively prove pre-existing database contents were untampered.",
                metadataIntegrityService.getActiveKeyId());

        long signedCount = 0L;
        while (true) {
            Page<ObjectMeta> batch = objectMetaRepository.findByMetadataHmacIsNullAndMetadataHmacKeyIdIsNull(
                    PageRequest.of(0, DEFAULT_BATCH_SIZE));
            if (batch.isEmpty()) {
                break;
            }
            for (ObjectMeta meta : batch.getContent()) {
                metadataIntegrityService.sign(meta);
            }
            objectMetaRepository.saveAll(batch.getContent());
            objectMetaRepository.flush();
            signedCount += batch.getNumberOfElements();
        }

        log.info("Metadata HMAC backfill complete: signed {} previously unsigned row(s) with keyId='{}'.",
                signedCount, metadataIntegrityService.getActiveKeyId());
        return signedCount;
    }

    /**
     * Verifies all rows signed under {@code sourceKeyId} and re-signs them under the active key ID.
     * Refuses to re-sign any row that fails verification under {@code sourceKeyId}.
     */
    @Transactional
    public long rotateKey(String sourceKeyId) {
        if (!metadataIntegrityService.isEnabled()) {
            throw new IllegalStateException("Cannot rotate metadata HMAC keys when vault.security.metadata-hmac.enabled=false");
        }
        if (!StringUtils.hasText(sourceKeyId)) {
            throw new IllegalArgumentException("sourceKeyId must not be blank");
        }
        String normalizedSource = sourceKeyId.trim();
        if (normalizedSource.equals(metadataIntegrityService.getActiveKeyId())) {
            throw new IllegalArgumentException("sourceKeyId matches active key ID '" + normalizedSource + "'");
        }
        if (!metadataIntegrityService.hasVerificationKey(normalizedSource)) {
            throw new IllegalStateException(
                    "Cannot rotate from unknown key ID '" + normalizedSource
                            + "': configure it in VAULT_METADATA_HMAC_VERIFICATION_KEYS first.");
        }

        long rotatedCount = 0L;
        while (true) {
            Page<ObjectMeta> batch = objectMetaRepository.findByMetadataHmacKeyId(
                    normalizedSource, PageRequest.of(0, DEFAULT_BATCH_SIZE));
            if (batch.isEmpty()) {
                break;
            }
            for (ObjectMeta meta : batch.getContent()) {
                // Verify authenticity under the old key BEFORE re-signing under the new key
                metadataIntegrityService.verifyOrThrow(meta);
                metadataIntegrityService.sign(meta);
            }
            objectMetaRepository.saveAll(batch.getContent());
            objectMetaRepository.flush();
            rotatedCount += batch.getNumberOfElements();
        }

        log.info("Metadata HMAC key rotation complete: verified and re-signed {} row(s) from '{}' to '{}'.",
                rotatedCount, normalizedSource, metadataIntegrityService.getActiveKeyId());
        return rotatedCount;
    }
}
