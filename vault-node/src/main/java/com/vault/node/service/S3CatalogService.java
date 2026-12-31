package com.vault.node.service;

import com.vault.common.model.ObjectStatus;
import com.vault.common.util.ObjectKey;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.S3Bucket;
import com.vault.node.repository.S3BucketRepository;
import com.vault.node.security.MetadataIntegrityService;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Provides S3 bucket registry and deterministic lexicographic ListObjectsV2 queries
 * across Vault object namespaces ({bucket}/{key}), verifying object metadata HMACs.
 */
@Service
@RequiredArgsConstructor
public class S3CatalogService {

    private static final Pattern VALID_BUCKET = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$");

    public static class BucketAccessDeniedException extends RuntimeException {
        public BucketAccessDeniedException(String message) {
            super(message);
        }
    }

    public record BucketEntry(String name, OffsetDateTime createdAt) {}

    public record ListV2Page(
            String bucket,
            String prefix,
            String delimiter,
            int maxKeys,
            String continuationToken,
            String nextContinuationToken,
            boolean truncated,
            List<ObjectMeta> contents,
            List<String> commonPrefixes) {}

    private final S3BucketRepository bucketRepository;
    private final MetadataIntegrityService metadataIntegrityService;

    @PersistenceContext
    private EntityManager entityManager;

    @Autowired(required = false)
    private PlatformTransactionManager transactionManager;

    public static void validateBucketName(String bucket) {
        if (bucket == null || bucket.isBlank() || bucket.contains("..") || !VALID_BUCKET.matcher(bucket).matches()) {
            throw new IllegalArgumentException("Invalid S3 bucket name: " + bucket);
        }
    }

    public BucketEntry createBucket(String bucket) {
        return createBucket(bucket, null, true);
    }

    public BucketEntry createBucket(String bucket, String ownerCredentialId, boolean isAdmin) {
        validateBucketName(bucket);
        S3Bucket existing = bucketRepository.findById(bucket).orElse(null);
        if (existing != null) {
            if (!isAdmin && existing.getOwnerCredentialId() != null
                    && !existing.getOwnerCredentialId().equals(ownerCredentialId)) {
                throw new BucketAccessDeniedException("Access Denied: bucket belongs to another credential");
            }
            return new BucketEntry(existing.getName(), existing.getCreatedAt());
        }
        try {
            S3Bucket saved = runInRequiresNew(() -> {
                S3Bucket found = bucketRepository.findById(bucket).orElse(null);
                if (found != null) {
                    return found;
                }
                S3Bucket entity = new S3Bucket();
                entity.setName(bucket);
                entity.setCreatedAt(OffsetDateTime.now());
                entity.setOwnerCredentialId(ownerCredentialId);
                return bucketRepository.saveAndFlush(entity);
            });
            if (!isAdmin && saved.getOwnerCredentialId() != null
                    && !saved.getOwnerCredentialId().equals(ownerCredentialId)) {
                throw new BucketAccessDeniedException("Access Denied: bucket belongs to another credential");
            }
            return new BucketEntry(saved.getName(), saved.getCreatedAt());
        } catch (DataIntegrityViolationException ignored) {
            S3Bucket winner = bucketRepository.findById(bucket)
                    .orElseThrow(() -> new IllegalStateException("Bucket disappeared after concurrent create: " + bucket));
            if (!isAdmin && winner.getOwnerCredentialId() != null
                    && !winner.getOwnerCredentialId().equals(ownerCredentialId)) {
                throw new BucketAccessDeniedException("Access Denied: bucket belongs to another credential");
            }
            return new BucketEntry(winner.getName(), winner.getCreatedAt());
        }
    }

    public void ensureBucketNamespace(String bucket) {
        ensureBucketNamespace(bucket, null);
    }

    public void ensureBucketNamespace(String bucket, String ownerCredentialId) {
        if (bucket == null || !VALID_BUCKET.matcher(bucket).matches() || bucketRepository.existsById(bucket)) {
            return;
        }
        try {
            // Isolate insert in REQUIRES_NEW and catch PK violations outside the tx so neither
            // this method nor any caller's transaction is ever marked rollback-only.
            runInRequiresNew(() -> {
                if (!bucketRepository.existsById(bucket)) {
                    S3Bucket entity = new S3Bucket();
                    entity.setName(bucket);
                    entity.setCreatedAt(OffsetDateTime.now());
                    entity.setOwnerCredentialId(ownerCredentialId);
                    bucketRepository.saveAndFlush(entity);
                }
                return null;
            });
        } catch (DataIntegrityViolationException ignored) {
            // Concurrent PutObject / CreateBucket auto-registering the same bucket is benign.
        }
    }

    @Transactional(readOnly = true)
    public boolean canAccessBucket(String bucket, String actorId, boolean isAdmin) {
        if (isAdmin) {
            return true;
        }
        S3Bucket existing = bucketRepository.findById(bucket).orElse(null);
        if (existing == null || existing.getOwnerCredentialId() == null) {
            return true;
        }
        return existing.getOwnerCredentialId().equals(actorId);
    }

    public boolean isOwnedBy(String bucket, String owner, boolean claimIfNew) {
        S3Bucket existing = bucketRepository.findById(bucket).orElse(null);
        if (existing == null && claimIfNew && VALID_BUCKET.matcher(bucket).matches() && !hasObjects(bucket)) {
            ensureBucketNamespace(bucket, owner);
            existing = bucketRepository.findById(bucket).orElse(null);
        }
        return existing != null && owner.equals(existing.getOwnerCredentialId());
    }

    private boolean hasObjects(String bucket) {
        String escaped = bucket.replace("_", "\\_");
        return !entityManager.createQuery(
                        "SELECT m.objectId FROM ObjectMeta m WHERE m.objectId LIKE :prefix ESCAPE '\\'", String.class)
                .setParameter("prefix", escaped + "/%")
                .setMaxResults(1)
                .getResultList()
                .isEmpty();
    }

    private <T> T runInRequiresNew(Supplier<T> work) {
        if (transactionManager == null) {
            return work.get();
        }
        TransactionTemplate requiresNew = new TransactionTemplate(transactionManager);
        requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        return requiresNew.execute(status -> work.get());
    }

    @Transactional(readOnly = true)
    public boolean bucketExists(String bucket) {
        validateBucketName(bucket);
        if (bucketRepository.existsById(bucket)) {
            return true;
        }
        return !queryActiveByPrefix(bucket + "/", 1).isEmpty();
    }

    @Transactional
    public DeleteBucketOutcome deleteBucket(String bucket) {
        validateBucketName(bucket);
        boolean registered = bucketRepository.existsById(bucket);
        boolean hasObjects = !queryActiveByPrefix(bucket + "/", 1).isEmpty();
        if (!registered && !hasObjects) {
            return DeleteBucketOutcome.NOT_FOUND;
        }
        if (hasObjects) {
            return DeleteBucketOutcome.NOT_EMPTY;
        }
        bucketRepository.deleteById(bucket);
        return DeleteBucketOutcome.DELETED;
    }

    public enum DeleteBucketOutcome {
        DELETED,
        NOT_FOUND,
        NOT_EMPTY
    }

    @Transactional(readOnly = true)
    public List<BucketEntry> listBuckets() {
        return listBuckets(null, true);
    }

    @Transactional(readOnly = true)
    public List<BucketEntry> listBuckets(String actorId, boolean isAdmin) {
        Map<String, OffsetDateTime> buckets = new TreeMap<>();
        Set<String> deniedNamespaces = new LinkedHashSet<>();
        for (S3Bucket b : bucketRepository.findAllByOrderByNameAsc()) {
            if (!isAdmin && b.getOwnerCredentialId() != null && !b.getOwnerCredentialId().equals(actorId)) {
                deniedNamespaces.add(b.getName());
                continue;
            }
            buckets.put(b.getName(), b.getCreatedAt());
        }
        List<ObjectMeta> allLatest = entityManager.createQuery(
                "SELECT m FROM ObjectMeta m WHERE m.status = :active "
                        + "AND m.version = (SELECT MAX(m2.version) FROM ObjectMeta m2 "
                        + "WHERE m2.objectId = m.objectId AND m2.status IN (:active, :tomb)) "
                        + "ORDER BY m.objectId ASC",
                ObjectMeta.class)
                .setParameter("active", ObjectStatus.ACTIVE)
                .setParameter("tomb", ObjectStatus.TOMBSTONED)
                .getResultList();
        for (ObjectMeta meta : allLatest) {
            metadataIntegrityService.verifyOrThrow(meta);
            int slash = meta.getObjectId().indexOf('/');
            if (slash > 0) {
                String ns = meta.getObjectId().substring(0, slash);
                if (deniedNamespaces.contains(ns)) {
                    continue;
                }
                OffsetDateTime ts = meta.getCreatedAt() != null ? meta.getCreatedAt() : OffsetDateTime.now();
                buckets.merge(ns, ts, (oldTs, newTs) -> newTs.isBefore(oldTs) ? newTs : oldTs);
            }
        }
        List<BucketEntry> result = new ArrayList<>(buckets.size());
        buckets.forEach((name, ts) -> result.add(new BucketEntry(name, ts)));
        return result;
    }

    @Transactional(readOnly = true)
    public ListV2Page listObjectsV2(
            String bucket,
            String prefix,
            String delimiter,
            int maxKeys,
            String continuationToken) {
        validateBucketName(bucket);
        String safePrefix = prefix != null ? prefix : "";
        String safeDelim = (delimiter != null && !delimiter.isEmpty()) ? delimiter : null;
        int clampedMax = Math.max(0, Math.min(maxKeys, 1000));

        String marker = null;
        if (continuationToken != null && !continuationToken.isBlank()) {
            try {
                marker = new String(Base64.getUrlDecoder().decode(continuationToken.trim()), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid continuation-token");
            }
        }

        List<ObjectMeta> rows = queryActiveByPrefix(bucket + "/" + safePrefix, 0);
        int bucketPrefixLen = bucket.length() + 1;

        // Fold objects and delimited common prefixes in sorted lexicographical order
        LinkedHashMap<String, ObjectMeta> sortedObjectsAndNullForPrefixes = new LinkedHashMap<>();
        Set<String> seenPrefixes = new LinkedHashSet<>();

        for (ObjectMeta meta : rows) {
            metadataIntegrityService.verifyOrThrow(meta);
            String relKey = meta.getObjectId().substring(bucketPrefixLen);
            if (safeDelim != null) {
                int idx = relKey.indexOf(safeDelim, safePrefix.length());
                if (idx >= 0) {
                    String commonPrefix = relKey.substring(0, idx + safeDelim.length());
                    if (seenPrefixes.add(commonPrefix)) {
                        sortedObjectsAndNullForPrefixes.put(commonPrefix, null);
                    }
                    continue;
                }
            }
            sortedObjectsAndNullForPrefixes.put(relKey, meta);
        }

        // Apply continuation marker and paginate in combined entry order
        List<Map.Entry<String, ObjectMeta>> remaining = new ArrayList<>();
        for (Map.Entry<String, ObjectMeta> entry : sortedObjectsAndNullForPrefixes.entrySet()) {
            if (marker == null || entry.getKey().compareTo(marker) > 0) {
                remaining.add(entry);
            }
        }

        boolean truncated = remaining.size() > clampedMax;
        int take = Math.min(remaining.size(), clampedMax);
        List<ObjectMeta> contents = new ArrayList<>();
        List<String> commonPrefixes = new ArrayList<>();
        String lastEmitted = null;

        for (int i = 0; i < take; i++) {
            Map.Entry<String, ObjectMeta> e = remaining.get(i);
            lastEmitted = e.getKey();
            if (e.getValue() == null) {
                commonPrefixes.add(e.getKey());
            } else {
                contents.add(e.getValue());
            }
        }

        String nextToken = (truncated && lastEmitted != null)
                ? Base64.getUrlEncoder().withoutPadding().encodeToString(lastEmitted.getBytes(StandardCharsets.UTF_8))
                : null;

        return new ListV2Page(
                bucket,
                safePrefix,
                safeDelim,
                clampedMax,
                continuationToken,
                nextToken,
                truncated,
                contents,
                commonPrefixes);
    }

    private List<ObjectMeta> queryActiveByPrefix(String rawPrefix, int limit) {
        String escaped = ObjectKey.escapeLikePrefix(rawPrefix) + "%";
        var query = entityManager.createQuery(
                "SELECT m FROM ObjectMeta m WHERE m.status = :active "
                        + "AND m.version = (SELECT MAX(m2.version) FROM ObjectMeta m2 "
                        + "WHERE m2.objectId = m.objectId AND m2.status IN (:active, :tomb)) "
                        + "AND m.objectId LIKE :prefix ESCAPE '\\' "
                        + "ORDER BY m.objectId ASC",
                ObjectMeta.class)
                .setParameter("active", ObjectStatus.ACTIVE)
                .setParameter("tomb", ObjectStatus.TOMBSTONED)
                .setParameter("prefix", escaped);
        if (limit > 0) {
            query.setMaxResults(limit);
        }
        return query.getResultList();
    }
}
