package com.vault.node.service;

import com.vault.common.exception.StaleLeaderException;
import com.vault.common.model.DurabilityTier;
import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkId;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.model.Replica;
import com.vault.node.model.ReplicaId;
import com.vault.node.repository.ElectionRepository;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.MetadataIntegrityService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.OffsetDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
public class MetadataService {

    public static final String PENDING_STREAM_CHECKSUM =
            "0000000000000000000000000000000000000000000000000000000000000000";

    private static final ThreadLocal<String> PENDING_OBJECT_EVENT_TYPE = new ThreadLocal<>();

    public static <T> T withObjectEventType(String eventType, ObjectService.WriteCallable<T> action) throws Exception {
        String prev = PENDING_OBJECT_EVENT_TYPE.get();
        PENDING_OBJECT_EVENT_TYPE.set(eventType);
        try {
            return action.call();
        } finally {
            if (prev != null) {
                PENDING_OBJECT_EVENT_TYPE.set(prev);
            } else {
                PENDING_OBJECT_EVENT_TYPE.remove();
            }
        }
    }

    private final ObjectMetaRepository objectMetaRepository;
    private final ElectionRepository electionRepository;
    private final NodeRegistryService nodeRegistryService;
    private final MetadataIntegrityService metadataIntegrityService;
    private final ObjectChunkRepository objectChunkRepository;
    private final ObjectChunkReplicaRepository objectChunkReplicaRepository;
    private final ReplicaRepository replicaRepository;

    @Autowired(required = false)
    private CredentialQuotaService credentialQuotaService;

    @Autowired(required = false)
    private WebhookService webhookService;

    @Autowired(required = false)
    private com.vault.node.security.EnvelopeCipher envelopeCipher;

    @Autowired(required = false)
    private com.vault.node.repository.S3BucketRepository s3BucketRepository;

    @Autowired(required = false)
    private com.vault.node.repository.TenantRepository tenantRepository;

    @Autowired(required = false)
    private org.springframework.transaction.PlatformTransactionManager transactionManager;

    @jakarta.persistence.PersistenceContext
    private jakarta.persistence.EntityManager entityManager;

    public void setCredentialQuotaService(CredentialQuotaService credentialQuotaService) {
        this.credentialQuotaService = credentialQuotaService;
    }

    public void setTransactionManager(org.springframework.transaction.PlatformTransactionManager transactionManager) {
        this.transactionManager = transactionManager;
    }

    public MetadataService(
            ObjectMetaRepository objectMetaRepository,
            ElectionRepository electionRepository,
            NodeRegistryService nodeRegistryService,
            MetadataIntegrityService metadataIntegrityService) {
        this(objectMetaRepository, electionRepository, nodeRegistryService, metadataIntegrityService,
                null, null, null);
    }

    @Autowired
    public MetadataService(
            ObjectMetaRepository objectMetaRepository,
            ElectionRepository electionRepository,
            NodeRegistryService nodeRegistryService,
            MetadataIntegrityService metadataIntegrityService,
            ObjectChunkRepository objectChunkRepository,
            ObjectChunkReplicaRepository objectChunkReplicaRepository,
            ReplicaRepository replicaRepository) {
        this.objectMetaRepository = objectMetaRepository;
        this.electionRepository = electionRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.metadataIntegrityService = metadataIntegrityService;
        this.objectChunkRepository = objectChunkRepository;
        this.objectChunkReplicaRepository = objectChunkReplicaRepository;
        this.replicaRepository = replicaRepository;
    }

    public long claimVersion(String objectId, long size, String checksum, long term, DurabilityTier tier) {
        return claimVersion(objectId, size, checksum, term, tier, null, null);
    }

    public long claimVersion(
            String objectId,
            long size,
            String checksum,
            long term,
            DurabilityTier tier,
            Long chunkSize,
            Integer chunkCount) {
        return claimVersion(objectId, size, checksum, term, tier, chunkSize, chunkCount, null);
    }

    public long claimVersion(
            String objectId,
            long size,
            String checksum,
            long term,
            DurabilityTier tier,
            Long chunkSize,
            Integer chunkCount,
            String ownerCredentialId) {
        long initialReserved = 0L;
        if (ownerCredentialId != null && !ownerCredentialId.isBlank() && credentialQuotaService != null) {
            if (size > 0) {
                credentialQuotaService.reserve(ownerCredentialId, size);
                initialReserved = size;
            } else {
                credentialQuotaService.ensureInitialized(ownerCredentialId);
            }
        }

        final long reservedAmount = initialReserved;
        try {
            if (transactionManager != null) {
                org.springframework.transaction.support.TransactionTemplate claimTx =
                        new org.springframework.transaction.support.TransactionTemplate(transactionManager);
                claimTx.setIsolationLevel(
                        org.springframework.transaction.TransactionDefinition.ISOLATION_READ_COMMITTED);
                Long claimed = claimTx.execute(status -> claimVersionCore(
                        objectId, size, checksum, term, tier, chunkSize, chunkCount, ownerCredentialId, reservedAmount));
                return claimed != null ? claimed : 0L;
            }
            return claimVersionCore(
                    objectId, size, checksum, term, tier, chunkSize, chunkCount, ownerCredentialId, reservedAmount);
        } catch (Throwable t) {
            if (reservedAmount > 0 && credentialQuotaService != null) {
                try {
                    credentialQuotaService.releaseReservation(ownerCredentialId, reservedAmount);
                } catch (Exception releaseEx) {
                    t.addSuppressed(releaseEx);
                }
            }
            throw t;
        }
    }

    private long claimVersionCore(
            String objectId,
            long size,
            String checksum,
            long term,
            DurabilityTier tier,
            Long chunkSize,
            Integer chunkCount,
            String ownerCredentialId,
            long initialReserved) {
        UUID selfId = nodeRegistryService.getSelfNodeId();
        if (!electionRepository.verifyAndFenceLeaderLease(selfId, term)) {
            throw new StaleLeaderException(
                    "Node " + selfId + " does not hold an active leader lease for term " + term);
        }

        // Find latest version across ALL statuses to determine next version and verify its integrity
        Optional<ObjectMeta> maxVersion = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc(objectId);
        maxVersion.ifPresent(metadataIntegrityService::verifyOrThrow);
        long newVersion = maxVersion.map(m -> m.getVersion() + 1).orElse(1L);

        // Insert PENDING metadata row via explicit INSERT (Persistable.isNew() = true)
        ObjectMeta meta = new ObjectMeta();
        meta.setObjectId(objectId);
        meta.setVersion(newVersion);
        meta.setSizeBytes(size);
        meta.setChecksumSha256(checksum);
        meta.setTerm(term);
        meta.setDurabilityTier(tier);
        meta.setChunkSize(chunkSize);
        meta.setChunkCount(chunkCount);
        if (ownerCredentialId != null && !ownerCredentialId.isBlank()) {
            meta.setOwnerCredentialId(ownerCredentialId);
        }
        applyTenantAndKmsMetadata(meta, objectId);
        meta.setQuotaReservedBytes(initialReserved);
        meta.setStatus(ObjectStatus.PENDING);
        meta.normalizeCreatedAt();
        metadataIntegrityService.sign(meta);
        meta.markNew();

        objectMetaRepository.save(meta);
        objectMetaRepository.flush();
        return newVersion;
    }

    /**
     * Records a chunk row under leader lease + term fencing BEFORE replicating the chunk to peers,
     * so peers validating `/internal/replicate` against `object_chunks` always find an authoritative row.
     */
    @Transactional
    public void recordChunk(
            String objectId,
            long version,
            int chunkIndex,
            long sizeBytes,
            String sha256,
            long expectedTerm,
            Integer chunkOrder) {
        ObjectMeta meta = objectMetaRepository.findByObjectIdAndVersionForUpdate(objectId, version)
                .orElseGet(() -> objectMetaRepository.findById(new ObjectMetaId(objectId, version))
                        .orElseThrow(() -> new IllegalStateException("ObjectMeta not found for " + objectId + " v" + version)));
        if (entityManager != null && entityManager.contains(meta)) {
            entityManager.refresh(meta);
        }
        metadataIntegrityService.verifyOrThrow(meta);
        if (meta.getStatus() != ObjectStatus.PENDING) {
            throw new IllegalStateException("ObjectMeta " + objectId + " v" + version + " is not PENDING");
        }
        UUID selfId = nodeRegistryService.getSelfNodeId();
        if (!electionRepository.verifyAndFenceLeaderLease(selfId, expectedTerm)) {
            throw new StaleLeaderException(
                    "Node " + selfId + " does not hold an active leader lease for term " + expectedTerm);
        }
        if (!Long.valueOf(expectedTerm).equals(meta.getTerm())) {
            // Adopt new leader term strictly while still PENDING and fenced under current active lease.
            meta.setTerm(expectedTerm);
            metadataIntegrityService.sign(meta);
            objectMetaRepository.saveAndFlush(meta);
        }

        ObjectChunkId chunkId = new ObjectChunkId(objectId, version, chunkIndex);
        ObjectChunk existingChunk = objectChunkRepository.findById(chunkId).orElse(null);
        long deltaBytes = existingChunk == null
                ? sizeBytes
                : Math.max(0L, sizeBytes - existingChunk.getSizeBytes());
        if (deltaBytes > 0 && meta.getOwnerCredentialId() != null && credentialQuotaService != null) {
            credentialQuotaService.reserve(meta.getOwnerCredentialId(), deltaBytes);
            meta.setQuotaReservedBytes(meta.safeQuotaReservedBytes() + deltaBytes);
            objectMetaRepository.saveAndFlush(meta);
        }

        ObjectChunk chunk = existingChunk != null ? existingChunk : new ObjectChunk();
        if (existingChunk == null) {
            chunk.setObjectId(objectId);
            chunk.setVersion(version);
            chunk.setChunkIndex(chunkIndex);
            chunk.markNew();
        }
        chunk.setSizeBytes(sizeBytes);
        chunk.setSha256(sha256);
        chunk.setChunkOrder(chunkOrder != null ? chunkOrder : chunkIndex);
        objectChunkRepository.saveAndFlush(chunk);
    }

    @Transactional
    public void commitChunkedVersion(
            String objectId,
            long version,
            long totalSizeBytes,
            String wholeChecksumSha256,
            long chunkSize,
            int chunkCount,
            String contentType,
            String etag) {
        ObjectMeta meta = objectMetaRepository.findByObjectIdAndVersionForUpdate(objectId, version)
                .orElseGet(() -> objectMetaRepository.findById(new ObjectMetaId(objectId, version))
                        .orElseThrow(() -> new IllegalStateException("ObjectMeta not found for " + objectId + " v" + version)));
        if (entityManager != null && entityManager.contains(meta)) {
            entityManager.refresh(meta);
        }
        metadataIntegrityService.verifyOrThrow(meta);
        if (meta.getStatus() != ObjectStatus.PENDING) {
            throw new IllegalStateException(
                    "Cannot transition " + objectId + " v" + version + " from " + meta.getStatus() + " to ACTIVE");
        }
        UUID selfId = nodeRegistryService.getSelfNodeId();
        if (!electionRepository.verifyAndFenceLeaderLease(selfId, meta.getTerm())) {
            throw new StaleLeaderException(
                    "Stale leader or expired lease when committing chunked " + objectId + " v" + version
                            + " for term " + meta.getTerm());
        }
        meta.setSizeBytes(totalSizeBytes);
        meta.setChecksumSha256(wholeChecksumSha256);
        meta.setChunkSize(chunkSize);
        meta.setChunkCount(chunkCount);
        if (contentType != null && !contentType.isBlank()) {
            meta.setContentType(contentType);
        }
        if (etag != null && !etag.isBlank()) {
            meta.setEtag(etag);
        }
        long reserved = meta.safeQuotaReservedBytes();
        meta.setQuotaReservedBytes(0L);
        if (meta.getOwnerCredentialId() != null && credentialQuotaService != null) {
            credentialQuotaService.commitUsage(meta.getOwnerCredentialId(), reserved, totalSizeBytes);
        }
        meta.setStatus(ObjectStatus.ACTIVE);
        metadataIntegrityService.sign(meta);
        objectMetaRepository.saveAndFlush(meta);
        enqueueObjectCommitWebhook(meta, "OBJECT_PUT");

        // Materialize version-level replica health summary for nodes that received all chunks cleanly
        materializeWholeReplicaHealth(objectId, version, wholeChecksumSha256, chunkCount);
    }

    /**
     * Metadata-only commit for S3 CompleteMultipartUpload: assigns deterministic {@code chunkOrder}
     * across already-replicated part chunks, prunes any unselected retry chunks, and transitions
     * the version from PENDING to ACTIVE under leader lease and term fencing with ZERO byte copy.
     */
    @Transactional
    public List<Integer> commitMultipartChunkedVersion(
            String objectId,
            long version,
            List<Integer> orderedChunkIndices,
            long totalSizeBytes,
            String wholeChecksumSha256,
            long chunkSize,
            String contentType,
            String etag,
            long expectedTerm) {
        ObjectMeta meta = objectMetaRepository.findByObjectIdAndVersionForUpdate(objectId, version)
                .orElseGet(() -> objectMetaRepository.findById(new ObjectMetaId(objectId, version))
                        .orElseThrow(() -> new IllegalStateException("ObjectMeta not found for " + objectId + " v" + version)));
        if (entityManager != null && entityManager.contains(meta)) {
            entityManager.refresh(meta);
        }
        metadataIntegrityService.verifyOrThrow(meta);
        if (meta.getStatus() != ObjectStatus.PENDING) {
            throw new IllegalStateException(
                    "Cannot transition " + objectId + " v" + version + " from " + meta.getStatus() + " to ACTIVE");
        }
        UUID selfId = nodeRegistryService.getSelfNodeId();
        if (!electionRepository.verifyAndFenceLeaderLease(selfId, expectedTerm)) {
            throw new StaleLeaderException(
                    "Stale leader or expired lease when committing multipart " + objectId + " v" + version
                            + " for term " + expectedTerm);
        }
        meta.setTerm(expectedTerm);

        List<ObjectChunk> allChunks = objectChunkRepository.findOrderedChunks(objectId, version);
        Map<Integer, ObjectChunk> byIdx = new HashMap<>(allChunks.size());
        for (ObjectChunk c : allChunks) {
            byIdx.put(c.getChunkIndex(), c);
        }

        List<Integer> unusedChunkIndices = new java.util.ArrayList<>();
        java.util.Set<Integer> selectedSet = new java.util.HashSet<>(orderedChunkIndices);
        for (ObjectChunk existing : allChunks) {
            if (!selectedSet.contains(existing.getChunkIndex())) {
                unusedChunkIndices.add(existing.getChunkIndex());
            }
        }

        for (int order = 0; order < orderedChunkIndices.size(); order++) {
            int chunkIndex = orderedChunkIndices.get(order);
            ObjectChunk chunk = byIdx.get(chunkIndex);
            if (chunk == null) {
                throw new IllegalStateException(
                        "Missing object_chunks row for " + objectId + " v" + version + " c" + chunkIndex);
            }
            chunk.setChunkOrder(order);
            objectChunkRepository.save(chunk);
        }
        objectChunkRepository.flush();

        if (!unusedChunkIndices.isEmpty()) {
            objectChunkRepository.deleteByObjectIdAndVersionAndChunkIndexNotIn(
                    objectId, version, orderedChunkIndices);
            objectChunkRepository.flush();
        }

        meta.setSizeBytes(totalSizeBytes);
        meta.setChecksumSha256(wholeChecksumSha256);
        meta.setChunkSize(chunkSize);
        meta.setChunkCount(orderedChunkIndices.size());
        if (contentType != null && !contentType.isBlank()) {
            meta.setContentType(contentType);
        }
        if (etag != null && !etag.isBlank()) {
            meta.setEtag(etag);
        }
        long reserved = meta.safeQuotaReservedBytes();
        meta.setQuotaReservedBytes(0L);
        if (meta.getOwnerCredentialId() != null && credentialQuotaService != null) {
            credentialQuotaService.commitUsage(meta.getOwnerCredentialId(), reserved, totalSizeBytes);
        }
        meta.setStatus(ObjectStatus.ACTIVE);
        metadataIntegrityService.sign(meta);
        objectMetaRepository.saveAndFlush(meta);
        enqueueObjectCommitWebhook(meta, "OBJECT_PUT");

        materializeWholeReplicaHealth(objectId, version, wholeChecksumSha256, orderedChunkIndices.size());
        return unusedChunkIndices;
    }

    private void materializeWholeReplicaHealth(
            String objectId, long version, String wholeChecksumSha256, int chunkCount) {
        if (objectChunkReplicaRepository != null && replicaRepository != null) {
            List<ObjectChunkReplica> chunkReplicas =
                    objectChunkReplicaRepository.findByObjectIdAndVersion(objectId, version);
            Map<UUID, Integer> healthyPerNode = new HashMap<>();
            for (ObjectChunkReplica cr : chunkReplicas) {
                if (cr.getStatus() == ReplicaStatus.HEALTHY) {
                    healthyPerNode.merge(cr.getNodeId(), 1, Integer::sum);
                }
            }
            for (Map.Entry<UUID, Integer> entry : healthyPerNode.entrySet()) {
                if (entry.getValue() >= chunkCount) {
                    UUID nodeId = entry.getKey();
                    Replica r = replicaRepository.findById(new ReplicaId(objectId, version, nodeId))
                            .orElseGet(() -> {
                                Replica nr = new Replica();
                                nr.setObjectId(objectId);
                                nr.setVersion(version);
                                nr.setNodeId(nodeId);
                                return nr;
                            });
                    r.setChecksumSha256(wholeChecksumSha256);
                    r.setStatus(ReplicaStatus.HEALTHY);
                    r.setVerifiedAt(OffsetDateTime.now());
                    replicaRepository.save(r);
                }
            }
        }
    }

    @Transactional(readOnly = true)
    public List<ObjectChunk> findOrderedChunks(String objectId, long version) {
        if (objectChunkRepository == null) {
            return List.of();
        }
        return objectChunkRepository.findOrderedChunks(objectId, version);
    }

    @Transactional(readOnly = true)
    public long sumRetainedBytesForObject(String objectId) {
        return objectMetaRepository.sumSizeBytesByObjectIdAndStatusIn(
                objectId, List.of(ObjectStatus.ACTIVE, ObjectStatus.PENDING));
    }

    @Transactional(readOnly = true)
    public long sumPendingBytesForObject(String objectId) {
        return objectMetaRepository.sumSizeBytesByObjectIdAndStatus(objectId, ObjectStatus.PENDING);
    }

    @Transactional
    public void commitVersion(String objectId, long version) {
        commitWithFencing(objectId, version, ObjectStatus.ACTIVE, null, null);
    }

    @Transactional
    public void commitVersion(String objectId, long version, String contentType, String etag) {
        commitWithFencing(objectId, version, ObjectStatus.ACTIVE, contentType, etag);
    }

    @Transactional
    public void commitTombstone(String objectId, long version) {
        commitWithFencing(objectId, version, ObjectStatus.TOMBSTONED, null, null);
    }

    private void commitWithFencing(
            String objectId, long version, ObjectStatus targetStatus, String contentType, String etag) {
        ObjectMetaId id = new ObjectMetaId(objectId, version);
        ObjectMeta meta = objectMetaRepository.findById(id)
                .orElseThrow(() -> new IllegalStateException("ObjectMeta not found for " + objectId + " v" + version));
        metadataIntegrityService.verifyOrThrow(meta);
        if (meta.getStatus() != ObjectStatus.PENDING) {
            throw new IllegalStateException(
                    "Cannot transition " + objectId + " v" + version + " from " + meta.getStatus() + " to " + targetStatus);
        }
        UUID selfId = nodeRegistryService.getSelfNodeId();
        if (!electionRepository.verifyAndFenceLeaderLease(selfId, meta.getTerm())) {
            throw new StaleLeaderException(
                    "Stale leader or expired lease when committing " + objectId + " v" + version
                            + " for term " + meta.getTerm());
        }
        if (contentType != null && !contentType.isBlank()) {
            meta.setContentType(contentType);
        }
        if (etag != null && !etag.isBlank()) {
            meta.setEtag(etag);
        }
        long reserved = meta.safeQuotaReservedBytes();
        meta.setQuotaReservedBytes(0L);
        if (targetStatus == ObjectStatus.ACTIVE) {
            long committedBytes = meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L;
            if (meta.getOwnerCredentialId() != null && credentialQuotaService != null) {
                credentialQuotaService.commitUsage(meta.getOwnerCredentialId(), reserved, committedBytes);
            }
        } else if (reserved > 0 && meta.getOwnerCredentialId() != null && credentialQuotaService != null) {
            credentialQuotaService.releaseReservation(meta.getOwnerCredentialId(), reserved);
        }
        meta.setStatus(targetStatus);
        metadataIntegrityService.sign(meta);
        objectMetaRepository.save(meta);
        if (targetStatus == ObjectStatus.ACTIVE) {
            enqueueObjectCommitWebhook(meta, "OBJECT_PUT");
        } else if (targetStatus == ObjectStatus.TOMBSTONED) {
            enqueueObjectCommitWebhook(meta, "OBJECT_DELETE");
        }
    }

    private void applyTenantAndKmsMetadata(ObjectMeta meta, String objectId) {
        UUID tenantId = null;
        String kmsAlias = null;
        int slash = objectId == null ? -1 : objectId.indexOf('/');
        if (slash > 0 && s3BucketRepository != null) {
            tenantId = s3BucketRepository.findById(objectId.substring(0, slash))
                    .map(com.vault.node.model.S3Bucket::getTenantId)
                    .orElse(null);
            if (tenantId != null && tenantRepository != null) {
                kmsAlias = tenantRepository.findById(tenantId)
                        .map(com.vault.node.model.Tenant::getKmsKeyAlias)
                        .filter(a -> a != null && !a.isBlank())
                        .map(String::trim)
                        .orElse(null);
            }
        }
        if (tenantId != null) {
            meta.setTenantId(tenantId);
        }
        if (envelopeCipher != null && envelopeCipher.isEnabled()) {
            meta.setKmsKeyId(kmsAlias != null ? kmsAlias : envelopeCipher.activeKeyId());
        }
    }

    private void enqueueObjectCommitWebhook(ObjectMeta meta, String defaultEvent) {
        if (webhookService == null || meta == null) {
            return;
        }
        String override = PENDING_OBJECT_EVENT_TYPE.get();
        String eventType = (override != null && !override.isBlank()) ? override : defaultEvent;
        Map<String, Object> payload = new java.util.LinkedHashMap<>();
        payload.put("event", eventType);
        payload.put("objectId", meta.getObjectId());
        payload.put("version", meta.getVersion());
        payload.put("status", meta.getStatus().name());
        payload.put("sizeBytes", meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L);
        payload.put("checksumSha256", meta.getChecksumSha256());
        payload.put("timestamp", OffsetDateTime.now().toString());
        webhookService.enqueueObjectEvent(eventType, meta.getObjectId(), payload);
    }

    @Transactional
    public void rollbackVersion(String objectId, long version) {
        ObjectMetaId id = new ObjectMetaId(objectId, version);
        objectMetaRepository.findByObjectIdAndVersionForUpdate(objectId, version)
                .or(() -> objectMetaRepository.findById(id))
                .ifPresent(meta -> {
                    if (entityManager != null && entityManager.contains(meta)) {
                        entityManager.refresh(meta);
                    }
                    metadataIntegrityService.verifyOrThrow(meta);
                    if (meta.getStatus() == ObjectStatus.PENDING) {
                        long reserved = meta.safeQuotaReservedBytes();
                        meta.setQuotaReservedBytes(0L);
                        meta.setStatus(ObjectStatus.FAILED);
                        metadataIntegrityService.sign(meta);
                        objectMetaRepository.save(meta);
                        if (reserved > 0 && meta.getOwnerCredentialId() != null && credentialQuotaService != null) {
                            credentialQuotaService.releaseReservation(meta.getOwnerCredentialId(), reserved);
                        }
                    }
                });
    }

    @Transactional(readOnly = true)
    public ObjectMeta findLatestActive(String objectId) {
        Optional<ObjectMeta> latest = objectMetaRepository.findFirstByObjectIdAndStatusInOrderByVersionDesc(
                objectId, List.of(ObjectStatus.ACTIVE, ObjectStatus.TOMBSTONED));
        if (latest.isEmpty()) {
            return null;
        }
        ObjectMeta meta = latest.get();
        metadataIntegrityService.verifyOrThrow(meta);
        return meta.getStatus() == ObjectStatus.ACTIVE ? meta : null;
    }

    @Transactional(readOnly = true)
    public List<ObjectMeta> findAllActive() {
        List<ObjectMeta> results = objectMetaRepository.findByStatusOnlyLatest(ObjectStatus.ACTIVE);
        for (ObjectMeta meta : results) {
            metadataIntegrityService.verifyOrThrow(meta);
        }
        return results;
    }

    /**
     * Keyset-paginated read of latest ACTIVE objects strictly after {@code cursor}
     * (empty string starts from the beginning) so background scanners stay bounded in memory.
     */
    @Transactional(readOnly = true)
    public List<ObjectMeta> findActiveBatchAfterCursor(String cursor, int batchSize) {
        String safeCursor = cursor != null ? cursor : "";
        int safeLimit = Math.max(1, Math.min(batchSize, 1000));
        List<ObjectMeta> results = objectMetaRepository.findLatestByStatusAfterCursor(
                ObjectStatus.ACTIVE,
                safeCursor,
                org.springframework.data.domain.PageRequest.of(0, safeLimit));
        for (ObjectMeta meta : results) {
            metadataIntegrityService.verifyOrThrow(meta);
        }
        return results;
    }

    @Transactional(readOnly = true)
    public org.springframework.data.domain.Page<ObjectMeta> listObjects(String prefix, int limit) {
        return listObjects(prefix, limit, 0);
    }

    @Transactional(readOnly = true)
    public org.springframework.data.domain.Page<ObjectMeta> listObjects(String prefix, int limit, int pageIndex) {
        String escapedPrefix = com.vault.common.util.ObjectKey.escapeLikePrefix(prefix);
        int safePage = Math.max(0, pageIndex);
        int safeLimit = limit > 0 ? limit : 100;
        org.springframework.data.domain.Page<ObjectMeta> page = objectMetaRepository
                .findByObjectIdStartingWithAndStatusOnlyLatest(
                        escapedPrefix,
                        ObjectStatus.ACTIVE,
                        org.springframework.data.domain.PageRequest.of(safePage, safeLimit));
        for (ObjectMeta meta : page.getContent()) {
            metadataIntegrityService.verifyOrThrow(meta);
        }
        return page;
    }
}
