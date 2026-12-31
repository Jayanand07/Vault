package com.vault.node.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vault.common.model.ObjectStatus;
import com.vault.common.util.ObjectKey;
import com.vault.node.model.BucketLifecycleRule;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.model.Tenant;
import com.vault.node.repository.BucketLifecycleRuleRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.TenantRepository;
import com.vault.node.security.MetadataIntegrityService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Provides GCS/Drive-style platform capabilities backed directly by PostgreSQL:
 * version history, custom JSON metadata & search, WORM retention / legal hold,
 * monotonic offline-sync change feed, tenant registry, and bucket lifecycle rules.
 */
@Service
@RequiredArgsConstructor
public class PlatformService {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final Pattern VALID_SLUG = Pattern.compile("^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$");
    private static final int MAX_METADATA_KEYS = 32;
    private static final int MAX_METADATA_JSON_BYTES = 8192;

    private final ObjectMetaRepository objectMetaRepository;
    private final MetadataIntegrityService metadataIntegrityService;
    private final TenantRepository tenantRepository;
    private final BucketLifecycleRuleRepository lifecycleRuleRepository;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.vault.node.repository.S3BucketRepository s3BucketRepository;

    @Transactional
    public com.vault.node.model.S3Bucket setSoftDeleteRetention(String bucketName, Integer retentionDays) {
        S3CatalogService.validateBucketName(bucketName);
        if (retentionDays != null && (retentionDays < 0 || retentionDays > 365)) {
            throw new IllegalArgumentException("retentionDays must be between 0 and 365");
        }
        if (s3BucketRepository == null) {
            throw new IllegalStateException("S3BucketRepository unavailable");
        }
        com.vault.node.model.S3Bucket bucket = s3BucketRepository.findById(bucketName)
                .orElseGet(() -> {
                    com.vault.node.model.S3Bucket b = new com.vault.node.model.S3Bucket();
                    b.setName(bucketName);
                    b.setCreatedAt(OffsetDateTime.now());
                    return b;
                });
        bucket.setSoftDeleteRetentionDays(retentionDays == null || retentionDays == 0 ? null : retentionDays);
        return s3BucketRepository.saveAndFlush(bucket);
    }

    @Transactional(readOnly = true)
    public List<ObjectMeta> listVersions(String objectId) {
        List<ObjectMeta> rows = objectMetaRepository.findByObjectIdOrderByVersionDesc(objectId);
        return rows.stream()
                .filter(m -> m.getStatus() == ObjectStatus.ACTIVE || m.getStatus() == ObjectStatus.TOMBSTONED)
                .peek(metadataIntegrityService::verifyOrThrow)
                .toList();
    }

    @Transactional(readOnly = true)
    public ObjectMeta findActiveVersion(String objectId, long version) {
        ObjectMeta meta = objectMetaRepository.findById(new ObjectMetaId(objectId, version))
                .orElse(null);
        if (meta == null) {
            return null;
        }
        metadataIntegrityService.verifyOrThrow(meta);
        return meta.getStatus() == ObjectStatus.ACTIVE ? meta : null;
    }

    @Transactional
    public ObjectMeta updateCustomMetadata(String objectId, Map<String, String> metadata) {
        ObjectMeta latest = requireLatestActive(objectId);
        String json = serializeAndValidateMetadata(metadata);
        latest.setCustomMetadata(json);
        metadataIntegrityService.sign(latest);
        return objectMetaRepository.saveAndFlush(latest);
    }

    @Transactional
    public ObjectMeta updateRetention(
            String objectId,
            OffsetDateTime retentionUntil,
            Boolean legalHold,
            boolean isAdmin) {
        ObjectMeta latest = requireLatestActive(objectId);
        OffsetDateTime now = OffsetDateTime.now();

        if (retentionUntil != null) {
            if (!isAdmin && latest.getRetentionUntil() != null
                    && latest.getRetentionUntil().isAfter(now)
                    && retentionUntil.isBefore(latest.getRetentionUntil())) {
                throw new RetentionPolicyViolationException(
                        "Cannot shorten an active WORM retention lock without admin privileges");
            }
            latest.setRetentionUntil(retentionUntil);
        }
        if (legalHold != null) {
            if (!isAdmin && !legalHold && Boolean.TRUE.equals(latest.getLegalHold())) {
                throw new RetentionPolicyViolationException("Releasing a legal hold requires admin privileges");
            }
            latest.setLegalHold(legalHold);
        }
        metadataIntegrityService.sign(latest);
        return objectMetaRepository.saveAndFlush(latest);
    }

    @Transactional(readOnly = true)
    public List<ObjectMeta> searchObjects(String query, String prefix, int limit) {
        int clamped = Math.max(1, Math.min(limit, 200));
        String safePrefix = ObjectKey.escapeLikePrefix(prefix != null ? prefix : "");
        String safeQuery = ObjectKey.escapeLikePrefix(query != null ? query : "");
        List<ObjectMeta> rows = objectMetaRepository.searchLatestByKeyOrMetadata(
                ObjectStatus.ACTIVE, safePrefix, safeQuery, PageRequest.of(0, clamped));
        for (ObjectMeta meta : rows) {
            metadataIntegrityService.verifyOrThrow(meta);
        }
        return rows;
    }

    @Transactional(readOnly = true)
    public List<com.vault.node.model.S3Bucket> listBucketsForOwner(String ownerId, boolean unrestricted) {
        if (s3BucketRepository == null) {
            return List.of();
        }
        if (unrestricted) {
            return s3BucketRepository.findAllByOrderByNameAsc();
        }
        if (ownerId == null || ownerId.isBlank()) {
            return List.of();
        }
        return s3BucketRepository.findByOwnerCredentialIdOrderByNameAsc(ownerId);
    }

    @Transactional
    public com.vault.node.model.S3Bucket createOrClaimBucket(String bucketName, String ownerId, boolean isAdmin) {
        S3CatalogService.validateBucketName(bucketName);
        if (s3BucketRepository == null) {
            throw new IllegalStateException("S3BucketRepository unavailable");
        }
        com.vault.node.model.S3Bucket existing = s3BucketRepository.findById(bucketName).orElse(null);
        if (existing != null) {
            if (!isAdmin && existing.getOwnerCredentialId() != null
                    && !existing.getOwnerCredentialId().equals(ownerId)) {
                throw new RetentionPolicyViolationException("Bucket belongs to another owner: " + bucketName);
            }
            if (!isAdmin && existing.getOwnerCredentialId() == null) {
                throw new RetentionPolicyViolationException("Unowned bucket requires admin claim: " + bucketName);
            }
            return existing;
        }
        com.vault.node.model.S3Bucket bucket = new com.vault.node.model.S3Bucket();
        bucket.setName(bucketName);
        bucket.setOwnerCredentialId(ownerId);
        bucket.setCreatedAt(OffsetDateTime.now());
        return s3BucketRepository.saveAndFlush(bucket);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getSyncChanges(long cursor, int limit) {
        return getSyncChanges(cursor, limit, null);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getSyncChanges(long cursor, int limit, java.util.Set<String> allowedBuckets) {
        long safeCursor = Math.max(0L, cursor);
        int clamped = Math.max(1, Math.min(limit, 500));
        if (allowedBuckets != null && allowedBuckets.isEmpty()) {
            return Map.of("changes", List.of(), "nextCursor", safeCursor, "hasMore", false);
        }
        List<ObjectMeta> rows = objectMetaRepository.findByChangeSeqGreaterThanOrderByChangeSeqAsc(
                safeCursor, PageRequest.of(0, clamped + 1));
        boolean hasMore = rows.size() > clamped;
        List<ObjectMeta> page = hasMore ? rows.subList(0, clamped) : rows;
        long nextCursor = safeCursor;
        List<Map<String, Object>> changes = new java.util.ArrayList<>(page.size());
        for (ObjectMeta m : page) {
            if (m.getChangeSeq() != null && m.getChangeSeq() > nextCursor) {
                nextCursor = m.getChangeSeq();
            }
            if (m.getStatus() != ObjectStatus.ACTIVE && m.getStatus() != ObjectStatus.TOMBSTONED) {
                continue;
            }
            if (allowedBuckets != null) {
                int slash = m.getObjectId() != null ? m.getObjectId().indexOf('/') : -1;
                if (slash <= 0 || !allowedBuckets.contains(m.getObjectId().substring(0, slash))) {
                    continue;
                }
            }
            metadataIntegrityService.verifyOrThrow(m);
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("changeSeq", m.getChangeSeq());
            item.put("objectId", m.getObjectId());
            item.put("version", m.getVersion());
            item.put("status", m.getStatus().name());
            item.put("sizeBytes", m.getSizeBytes());
            item.put("checksumSha256", m.getChecksumSha256());
            item.put("etag", m.getEtag());
            item.put("contentType", m.getContentType());
            item.put("createdAt", m.getCreatedAt());
            item.put("legalHold", Boolean.TRUE.equals(m.getLegalHold()));
            if (m.getRetentionUntil() != null) {
                item.put("retentionUntil", m.getRetentionUntil());
            }
            changes.add(item);
        }
        if (hasMore && !page.isEmpty() && page.get(page.size() - 1).getChangeSeq() != null) {
            nextCursor = Math.max(nextCursor, page.get(page.size() - 1).getChangeSeq());
        }
        return Map.of(
                "changes", changes,
                "nextCursor", nextCursor,
                "hasMore", hasMore);
    }

    @Transactional
    public Tenant createTenant(String slug, String name, String planTier, Long quotaBytes) {
        String normSlug = slug == null ? "" : slug.trim().toLowerCase(Locale.ROOT);
        if (!VALID_SLUG.matcher(normSlug).matches()) {
            throw new IllegalArgumentException(
                    "Invalid tenant slug; expected 3..64 lowercase letters, digits, or hyphens.");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Tenant name must not be empty");
        }
        if (quotaBytes != null && quotaBytes < 0) {
            throw new IllegalArgumentException("quotaBytes must be >= 0");
        }
        if (tenantRepository.findBySlug(normSlug).isPresent()) {
            throw new IllegalArgumentException("Tenant slug already exists: " + normSlug);
        }
        Tenant tenant = new Tenant();
        tenant.setId(UUID.randomUUID());
        tenant.setSlug(normSlug);
        tenant.setName(name.trim());
        tenant.setPlanTier(planTier != null && !planTier.isBlank() ? planTier.trim().toLowerCase(Locale.ROOT) : "starter");
        tenant.setQuotaBytes(quotaBytes);
        tenant.setStatus("ACTIVE");
        tenant.setCreatedAt(OffsetDateTime.now());
        return tenantRepository.saveAndFlush(tenant);
    }

    @Transactional(readOnly = true)
    public List<Tenant> listTenants() {
        return tenantRepository.findAllByOrderByCreatedAtDesc();
    }

    @Transactional
    public BucketLifecycleRule createLifecycleRule(
            String bucketName,
            String prefix,
            Integer expireAfterDays,
            Integer keepLastVersions) {
        S3CatalogService.validateBucketName(bucketName);
        if (expireAfterDays == null && keepLastVersions == null) {
            throw new IllegalArgumentException("Provide expireAfterDays and/or keepLastVersions");
        }
        if (expireAfterDays != null && expireAfterDays <= 0) {
            throw new IllegalArgumentException("expireAfterDays must be > 0");
        }
        if (keepLastVersions != null && keepLastVersions <= 0) {
            throw new IllegalArgumentException("keepLastVersions must be > 0");
        }
        BucketLifecycleRule rule = new BucketLifecycleRule();
        rule.setId(UUID.randomUUID());
        rule.setBucketName(bucketName);
        rule.setPrefix(prefix != null ? prefix : "");
        rule.setExpireAfterDays(expireAfterDays);
        rule.setKeepLastVersions(keepLastVersions);
        rule.setEnabled(true);
        rule.setCreatedAt(OffsetDateTime.now());
        return lifecycleRuleRepository.saveAndFlush(rule);
    }

    @Transactional(readOnly = true)
    public List<BucketLifecycleRule> listLifecycleRules(String bucketName) {
        S3CatalogService.validateBucketName(bucketName);
        return lifecycleRuleRepository.findByBucketNameOrderByCreatedAtAsc(bucketName);
    }

    @Transactional
    public boolean deleteLifecycleRule(String bucketName, UUID ruleId) {
        BucketLifecycleRule existing = lifecycleRuleRepository.findById(ruleId).orElse(null);
        if (existing == null || !existing.getBucketName().equals(bucketName)) {
            return false;
        }
        lifecycleRuleRepository.delete(existing);
        return true;
    }

    private ObjectMeta requireLatestActive(String objectId) {
        ObjectMeta latest = objectMetaRepository.findFirstByObjectIdAndStatusInOrderByVersionDesc(
                        objectId, List.of(ObjectStatus.ACTIVE, ObjectStatus.TOMBSTONED))
                .orElse(null);
        if (latest == null) {
            throw new IllegalArgumentException("Object not found: " + objectId);
        }
        metadataIntegrityService.verifyOrThrow(latest);
        if (latest.getStatus() != ObjectStatus.ACTIVE) {
            throw new IllegalArgumentException("Object is tombstoned (restore it first): " + objectId);
        }
        return latest;
    }

    private static String serializeAndValidateMetadata(Map<String, String> metadata) {
        if (metadata == null || metadata.isEmpty()) {
            return null;
        }
        if (metadata.size() > MAX_METADATA_KEYS) {
            throw new IllegalArgumentException("Custom metadata supports at most " + MAX_METADATA_KEYS + " entries");
        }
        Map<String, String> cleaned = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : metadata.entrySet()) {
            String k = e.getKey() != null ? e.getKey().trim() : "";
            String v = e.getValue() != null ? e.getValue() : "";
            if (k.isEmpty() || k.length() > 128) {
                throw new IllegalArgumentException("Metadata keys must be 1..128 characters");
            }
            if (v.length() > 1024) {
                throw new IllegalArgumentException("Metadata values must be <= 1024 characters");
            }
            cleaned.put(k, v);
        }
        try {
            String json = OBJECT_MAPPER.writeValueAsString(cleaned);
            if (json.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_METADATA_JSON_BYTES) {
                throw new IllegalArgumentException("Custom metadata exceeds 8 KiB limit");
            }
            return json;
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Invalid metadata map", e);
        }
    }
}
