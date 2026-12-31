package com.vault.node.service;

import com.vault.common.model.ObjectStatus;
import com.vault.node.election.NodeState;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.stream.Stream;

@Service
@Slf4j
public class GarbageCollector {

    private final ObjectMetaRepository objectMetaRepository;
    private final com.vault.node.repository.ReplicaRepository replicaRepository;
    private final com.vault.node.repository.NodeRepository nodeRepository;
    private final NodeRegistryService nodeRegistryService;
    private final org.springframework.web.reactive.function.client.WebClient internalWebClient;
    private final LocalStorageService localStorageService;
    private final NodeState nodeState;
    private final com.vault.node.security.MetadataIntegrityService metadataIntegrityService;
    private final com.vault.node.metrics.VaultMetrics vaultMetrics;

    @Autowired(required = false)
    private org.springframework.beans.factory.ObjectProvider<S3MultipartService> s3MultipartServiceProvider;

    @Autowired(required = false)
    private ObjectChunkReplicaRepository objectChunkReplicaRepository;

    @Autowired(required = false)
    private ObjectChunkRepository objectChunkRepository;

    @Autowired(required = false)
    private CredentialQuotaService credentialQuotaService;

    @Autowired(required = false)
    private com.vault.node.repository.S3BucketRepository s3BucketRepository;

    @Autowired(required = false)
    private org.springframework.transaction.PlatformTransactionManager transactionManager;

    @Autowired(required = false)
    private com.vault.node.repository.IdempotencyKeyRepository idempotencyKeyRepository;

    @Autowired(required = false)
    private com.vault.node.repository.MultipartUploadRepository multipartUploadRepository;

    public void setCredentialQuotaService(CredentialQuotaService credentialQuotaService) {
        this.credentialQuotaService = credentialQuotaService;
    }

    public GarbageCollector(
            ObjectMetaRepository objectMetaRepository,
            com.vault.node.repository.ReplicaRepository replicaRepository,
            com.vault.node.repository.NodeRepository nodeRepository,
            NodeRegistryService nodeRegistryService,
            org.springframework.web.reactive.function.client.WebClient internalWebClient,
            LocalStorageService localStorageService,
            NodeState nodeState,
            com.vault.node.security.MetadataIntegrityService metadataIntegrityService) {
        this(objectMetaRepository, replicaRepository, nodeRepository, nodeRegistryService,
                internalWebClient, localStorageService, nodeState, metadataIntegrityService, null);
    }

    @Autowired
    public GarbageCollector(
            ObjectMetaRepository objectMetaRepository,
            com.vault.node.repository.ReplicaRepository replicaRepository,
            com.vault.node.repository.NodeRepository nodeRepository,
            NodeRegistryService nodeRegistryService,
            org.springframework.web.reactive.function.client.WebClient internalWebClient,
            LocalStorageService localStorageService,
            NodeState nodeState,
            com.vault.node.security.MetadataIntegrityService metadataIntegrityService,
            @Autowired(required = false) com.vault.node.metrics.VaultMetrics vaultMetrics) {
        this.objectMetaRepository = objectMetaRepository;
        this.replicaRepository = replicaRepository;
        this.nodeRepository = nodeRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.internalWebClient = internalWebClient;
        this.localStorageService = localStorageService;
        this.nodeState = nodeState;
        this.metadataIntegrityService = metadataIntegrityService;
        this.vaultMetrics = vaultMetrics;
    }

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @Value("${vault.node.data-dir}")
    private String dataDirStr;

    @Value("${vault.gc.tombstone-ttl-hours:72}")
    private long tombstoneTtlHours = 72;

    @Value("${vault.gc.failed-version-ttl-hours:24}")
    private long failedVersionTtlHours = 24;

    @Value("${vault.gc.superseded-version-ttl-hours:24}")
    private long supersededVersionTtlHours = 24;

    @Value("${vault.gc.pending-version-ttl-hours:6}")
    private long pendingVersionTtlHours = 6;

    /**
     * Deletes the extra replica DB row first, then removes its physical file locally or on the target peer.
     */
    public void queueRemoval(Replica replica) {
        log.info("Queueing removal for extra replica on node {}: {} v{}",
                replica.getNodeId(), replica.getObjectId(), replica.getVersion());
        deleteReplicaAndFile(replica);
    }

    public void queueChunkRemoval(ObjectChunkReplica chunkReplica) {
        log.info("Queueing removal for extra chunk replica on node {}: {} v{} c{}",
                chunkReplica.getNodeId(), chunkReplica.getObjectId(), chunkReplica.getVersion(), chunkReplica.getChunkIndex());
        deleteChunkReplicaAndFile(chunkReplica);
    }

    /**
     * Synchronously purges physical chunk/replica files and metadata for a single FAILED/TOMBSTONED version.
     * Used by abort/expired multipart upload paths so staged chunks are deleted immediately.
     */
    public boolean purgeVersionNow(String objectId, long version) {
        ObjectMeta meta = objectMetaRepository.findById(new com.vault.node.model.ObjectMetaId(objectId, version))
                .orElse(null);
        if (meta == null) {
            return true;
        }
        if (meta.getStatus() == ObjectStatus.ACTIVE) {
            return false;
        }
        if (!verifyMetadataSafely(meta)) {
            return false;
        }
        if (purgeReplicasForVersion(meta)) {
            deleteVersionMetadata(meta);
            log.info("GC: Immediately purged {} v{} replicas, chunks, and metadata.", objectId, version);
            return true;
        }
        return false;
    }

    /**
     * Best-effort cleanup of older versions strictly below {@code beforeExclusiveVersion} after a tombstone commits.
     */
    public void purgePriorVersions(String objectId, long beforeExclusiveVersion) {
        List<ObjectMeta> versions = objectMetaRepository.findByObjectIdOrderByVersionAsc(objectId);
        for (ObjectMeta oldVer : versions) {
            if (oldVer.getVersion() < beforeExclusiveVersion) {
                if (!verifyMetadataSafely(oldVer) || oldVer.isRetentionLocked(OffsetDateTime.now())) {
                    continue;
                }
                if (purgeReplicasForVersion(oldVer)) {
                    deleteVersionMetadata(oldVer);
                }
            }
        }
    }

    private long softDeleteDays(String objectId) {
        int slash = objectId == null ? -1 : objectId.indexOf('/');
        if (s3BucketRepository == null || slash <= 0) {
            return 0L;
        }
        return s3BucketRepository.findById(objectId.substring(0, slash))
                .map(b -> b.getSoftDeleteRetentionDays() == null ? 0L : b.getSoftDeleteRetentionDays().longValue())
                .orElse(0L);
    }

    private boolean isPastKeepWindow(ObjectMeta oldVer, long ttlHours) {
        OffsetDateTime replacedAt = objectMetaRepository.findByObjectIdOrderByVersionAsc(oldVer.getObjectId()).stream()
                .filter(m -> m.getVersion() > oldVer.getVersion())
                .filter(m -> m.getStatus() == ObjectStatus.ACTIVE || m.getStatus() == ObjectStatus.TOMBSTONED)
                .map(ObjectMeta::getCreatedAt)
                .filter(java.util.Objects::nonNull)
                .findFirst()
                .orElse(null);
        if (replacedAt == null) {
            return true;
        }
        long keepHours = Math.max(ttlHours, softDeleteDays(oldVer.getObjectId()) * 24L);
        return !replacedAt.plusHours(keepHours).isAfter(OffsetDateTime.now());
    }

    // Run every 2 minutes by default
    @Scheduled(fixedDelayString = "${vault.gc.sweep-interval-ms:120000}")
    public void sweep() {
        if (!nodeState.isLeader()) {
            log.debug("Skipping GC sweep on non-leader node");
            return;
        }

        log.info("Starting Garbage Collection sweep...");

        OffsetDateTime tombstoneThreshold = OffsetDateTime.now().minus(tombstoneTtlHours, ChronoUnit.HOURS);
        OffsetDateTime failedThreshold = OffsetDateTime.now().minus(failedVersionTtlHours, ChronoUnit.HOURS);
        OffsetDateTime supersededThreshold = OffsetDateTime.now().minus(supersededVersionTtlHours, ChronoUnit.HOURS);
        OffsetDateTime pendingThreshold = OffsetDateTime.now().minus(pendingVersionTtlHours, ChronoUnit.HOURS);

        // 1. & 2. Purge aged TOMBSTONED and FAILED rows per version (replicas + disk files BEFORE objects row)
        List<ObjectMeta> toDelete = objectMetaRepository.findGcCandidates(
                ObjectStatus.TOMBSTONED, ObjectStatus.FAILED,
                tombstoneThreshold, failedThreshold);

        for (ObjectMeta meta : toDelete) {
            try {
                if (!verifyMetadataSafely(meta)) {
                    continue;
                }
                if (meta.getStatus() == ObjectStatus.TOMBSTONED) {
                    if (meta.getCreatedAt() != null
                            && meta.getCreatedAt().plusDays(softDeleteDays(meta.getObjectId())).isAfter(OffsetDateTime.now())) {
                        continue;
                    }
                    boolean priorAllCleared = true;
                    List<ObjectMeta> allVersions = objectMetaRepository.findByObjectIdOrderByVersionAsc(meta.getObjectId());
                    for (ObjectMeta oldVer : allVersions) {
                        if (oldVer.getVersion() < meta.getVersion()) {
                            if (!verifyMetadataSafely(oldVer) || oldVer.isRetentionLocked(OffsetDateTime.now())) {
                                priorAllCleared = false;
                                continue;
                            }
                            if (purgeReplicasForVersion(oldVer)) {
                                deleteVersionMetadata(oldVer);
                            } else {
                                priorAllCleared = false;
                            }
                        }
                    }
                    if (!priorAllCleared) {
                        log.warn("GC: Deferring deletion of tombstone {} v{} until all prior versions' replicas clear.",
                                meta.getObjectId(), meta.getVersion());
                        continue;
                    }
                }

                if (purgeReplicasForVersion(meta)) {
                    deleteVersionMetadata(meta);
                    log.info("GC: Deleted metadata for {} v{} completely.", meta.getObjectId(), meta.getVersion());
                } else {
                    log.warn("GC: Cannot delete metadata for {} v{} yet; replicas still remain.",
                            meta.getObjectId(), meta.getVersion());
                }
            } catch (Exception e) {
                recordGcFailure();
                log.error("GC sweep failed for candidate {} v{}; continuing with next candidate",
                        meta.getObjectId(), meta.getVersion(), e);
            }
        }

        // 2b. Purge aged superseded ACTIVE versions superseded by a newer ACTIVE or TOMBSTONED version
        List<ObjectMeta> superseded = objectMetaRepository.findSupersededActiveVersions(
                ObjectStatus.ACTIVE, ObjectStatus.TOMBSTONED, supersededThreshold);
        for (ObjectMeta oldVer : superseded) {
            try {
                if (!verifyMetadataSafely(oldVer)) {
                    continue;
                }
                if (oldVer.isRetentionLocked(OffsetDateTime.now()) || !isPastKeepWindow(oldVer, supersededVersionTtlHours)) {
                    continue;
                }
                if (purgeReplicasForVersion(oldVer)) {
                    deleteVersionMetadata(oldVer);
                    log.info("GC: Purged superseded version {} v{}.", oldVer.getObjectId(), oldVer.getVersion());
                } else {
                    log.warn("GC: Deferring deletion of superseded {} v{}; replicas still remain.",
                            oldVer.getObjectId(), oldVer.getVersion());
                }
            } catch (Exception e) {
                recordGcFailure();
                log.error("GC sweep failed for superseded candidate {} v{}; continuing with next candidate",
                        oldVer.getObjectId(), oldVer.getVersion(), e);
            }
        }

        // 2c. Purge orphaned PENDING versions left behind by leader crashes (skip active multipart uploads)
        List<ObjectMeta> expiredPending = objectMetaRepository.findExpiredPendingVersions(
                ObjectStatus.PENDING, pendingThreshold);
        for (ObjectMeta pending : expiredPending) {
            try {
                if (multipartUploadRepository != null
                        && multipartUploadRepository.existsByObjectIdAndVersionAndStatus(
                                pending.getObjectId(), pending.getVersion(), "IN_PROGRESS")) {
                    continue;
                }
                if (!verifyMetadataSafely(pending)) {
                    continue;
                }
                if (purgeReplicasForVersion(pending)) {
                    deleteVersionMetadata(pending);
                    log.info("GC: Purged expired PENDING version {} v{}.", pending.getObjectId(), pending.getVersion());
                } else {
                    log.warn("GC: Deferring deletion of expired PENDING {} v{}; replicas still remain.",
                            pending.getObjectId(), pending.getVersion());
                }
            } catch (Exception e) {
                recordGcFailure();
                log.error("GC sweep failed for expired PENDING candidate {} v{}; continuing with next candidate",
                        pending.getObjectId(), pending.getVersion(), e);
            }
        }

        // 2d. Purge expired idempotency_keys rows so the table stays bounded
        if (idempotencyKeyRepository != null) {
            try {
                int deletedKeys = runInGcTransaction(() -> idempotencyKeyRepository.deleteExpired(OffsetDateTime.now()));
                if (deletedKeys > 0) {
                    log.info("GC: Deleted {} expired idempotency_keys rows.", deletedKeys);
                }
            } catch (Exception e) {
                recordGcFailure();
                log.error("GC sweep failed while deleting expired idempotency_keys", e);
            }
        }

        // 3. Clean .tombstone marker files from disk
        Path tombstonesDir = Paths.get(dataDirStr, "tombstones");
        if (Files.exists(tombstonesDir)) {
            try (Stream<Path> stream = Files.walk(tombstonesDir)) {
                List<Path> oldMarkers = stream.filter(Files::isRegularFile)
                        .filter(p -> p.toString().endsWith(".tombstone"))
                        .filter(p -> {
                            try {
                                return Files.getLastModifiedTime(p).toInstant()
                                        .isBefore(tombstoneThreshold.toInstant());
                            } catch (IOException e) {
                                return false;
                            }
                        }).toList();

                long deletedMarkers = 0;
                for (Path p : oldMarkers) {
                    try {
                        Files.deleteIfExists(p);
                        deletedMarkers++;
                    } catch (IOException ignored) {}
                }

                if (deletedMarkers > 0) {
                    log.info("GC: Deleted {} old .tombstone markers from disk.", deletedMarkers);
                }
            } catch (IOException e) {
                log.error("Failed to sweep tombstones directory", e);
            }
        }

        S3MultipartService multipartSvc = s3MultipartServiceProvider != null
                ? s3MultipartServiceProvider.getIfAvailable()
                : null;
        if (multipartSvc != null) {
            try {
                multipartSvc.cleanupAbandonedUploads();
            } catch (Exception e) {
                recordGcFailure();
                log.error("Failed to sweep abandoned S3 multipart uploads", e);
            }
        }

        log.info("Garbage Collection sweep complete.");
    }

    private boolean verifyMetadataSafely(ObjectMeta meta) {
        try {
            metadataIntegrityService.verifyOrThrow(meta);
            return true;
        } catch (com.vault.node.security.MetadataIntegrityException e) {
            log.error("GC refusing to purge or delete {} v{} due to metadata integrity failure",
                    meta.getObjectId(), meta.getVersion());
            return false;
        }
    }

    private void deleteVersionMetadata(ObjectMeta meta) {
        Runnable deleteTask = () -> {
            if (objectChunkRepository != null) {
                List<ObjectChunk> chunks = objectChunkRepository.findOrderedChunks(meta.getObjectId(), meta.getVersion());
                if (!chunks.isEmpty()) {
                    objectChunkRepository.deleteAll(chunks);
                }
            }
            if (credentialQuotaService != null && meta.getOwnerCredentialId() != null) {
                if (meta.getStatus() == ObjectStatus.ACTIVE) {
                    long bytes = meta.getSizeBytes() != null ? meta.getSizeBytes() : 0L;
                    credentialQuotaService.releaseCommittedOnGc(meta.getOwnerCredentialId(), bytes);
                } else if (meta.safeQuotaReservedBytes() > 0L) {
                    credentialQuotaService.releaseReservation(meta.getOwnerCredentialId(), meta.safeQuotaReservedBytes());
                }
            }
            objectMetaRepository.delete(meta);
        };
        if (transactionManager != null) {
            new org.springframework.transaction.support.TransactionTemplate(transactionManager)
                    .executeWithoutResult(status -> deleteTask.run());
        } else {
            deleteTask.run();
        }
    }

    private boolean purgeReplicasForVersion(ObjectMeta meta) {
        boolean allCleaned = true;
        if (objectChunkReplicaRepository != null) {
            List<ObjectChunkReplica> chunkReplicas =
                    objectChunkReplicaRepository.findByObjectIdAndVersion(meta.getObjectId(), meta.getVersion());
            for (ObjectChunkReplica cr : chunkReplicas) {
                try {
                    deleteChunkReplicaAndFile(cr);
                } catch (Exception e) {
                    allCleaned = false;
                    recordGcFailure();
                    log.error("GC: Chunk replica cleanup failed for {} v{} c{} on node {}: {}",
                            cr.getObjectId(), cr.getVersion(), cr.getChunkIndex(), cr.getNodeId(), e.getMessage());
                }
            }
        }
        List<Replica> replicas = replicaRepository.findByObjectIdAndVersion(meta.getObjectId(), meta.getVersion());
        for (Replica r : replicas) {
            try {
                deleteReplicaAndFile(r);
            } catch (Exception e) {
                allCleaned = false;
                recordGcFailure();
                log.error("GC: Replica cleanup failed for {} v{} on node {}: {}",
                        r.getObjectId(), r.getVersion(), r.getNodeId(), e.getMessage());
            }
        }
        boolean chunksEmpty = objectChunkReplicaRepository == null
                || objectChunkReplicaRepository.findByObjectIdAndVersion(meta.getObjectId(), meta.getVersion()).isEmpty();
        return allCleaned
                && chunksEmpty
                && replicaRepository.findByObjectIdAndVersion(meta.getObjectId(), meta.getVersion()).isEmpty();
    }

    /**
     * Best-effort cleanup of physical chunk files whose DB tracking rows were pruned on multipart retry commit.
     */
    public void purgeOrphanedChunkFiles(List<ObjectChunkReplica> orphanedReplicas) {
        if (orphanedReplicas == null || orphanedReplicas.isEmpty()) {
            return;
        }
        java.util.UUID selfId = nodeRegistryService.getSelfNodeId();
        for (ObjectChunkReplica cr : orphanedReplicas) {
            try {
                if (cr.getNodeId().equals(selfId)) {
                    localStorageService.deleteChunkFile(cr.getObjectId(), cr.getVersion(), cr.getChunkIndex());
                    continue;
                }
                com.vault.node.model.Node targetNode = nodeRepository.findById(cr.getNodeId()).orElse(null);
                if (targetNode == null) {
                    continue;
                }
                java.net.URI gcUri = org.springframework.web.util.UriComponentsBuilder
                        .fromHttpUrl("http://" + targetNode.getAddress() + "/internal/gc")
                        .queryParam("key", cr.getObjectId())
                        .queryParam("version", cr.getVersion())
                        .queryParam("chunkIndex", cr.getChunkIndex())
                        .build()
                        .encode()
                        .toUri();
                internalWebClient.delete()
                        .uri(gcUri)
                        .header("X-Vault-Node-Secret", nodeSecret)
                        .retrieve()
                        .toBodilessEntity()
                        .block();
            } catch (Exception e) {
                recordGcFailure();
                log.warn("GC: Failed removing orphaned multipart retry chunk {} v{} c{} on node {}: {}",
                        cr.getObjectId(), cr.getVersion(), cr.getChunkIndex(), cr.getNodeId(), e.getMessage());
            }
        }
    }

    private <T> T runInGcTransaction(java.util.function.Supplier<T> work) {
        if (transactionManager != null) {
            return new org.springframework.transaction.support.TransactionTemplate(transactionManager)
                    .execute(status -> work.get());
        }
        return work.get();
    }

    private void recordGcFailure() {
        if (vaultMetrics != null) {
            vaultMetrics.incrementGcFailures();
        }
    }

    private void deleteChunkReplicaAndFile(ObjectChunkReplica cr) {
        if (cr.getNodeId().equals(nodeRegistryService.getSelfNodeId())) {
            localStorageService.deleteChunkFile(cr.getObjectId(), cr.getVersion(), cr.getChunkIndex());
            objectChunkReplicaRepository.delete(cr);
            return;
        }
        com.vault.node.model.Node targetNode = nodeRepository.findById(cr.getNodeId())
                .orElseThrow(() -> new IllegalStateException(
                        "GC cannot clean physical chunk replica for " + cr.getObjectId() + " v" + cr.getVersion()
                                + " c" + cr.getChunkIndex() + ": node " + cr.getNodeId() + " missing from registry"));
        java.net.URI gcUri = org.springframework.web.util.UriComponentsBuilder
                .fromHttpUrl("http://" + targetNode.getAddress() + "/internal/gc")
                .queryParam("key", cr.getObjectId())
                .queryParam("version", cr.getVersion())
                .queryParam("chunkIndex", cr.getChunkIndex())
                .build()
                .encode()
                .toUri();
        try {
            internalWebClient.delete()
                    .uri(gcUri)
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .retrieve()
                    .toBodilessEntity()
                    .block();
        } catch (Exception e) {
            log.error("GC: Failed to clean remote physical chunk replica for {} v{} c{} on node {}",
                    cr.getObjectId(), cr.getVersion(), cr.getChunkIndex(), cr.getNodeId(), e);
            throw new IllegalStateException(
                    "GC failed to clean physical chunk replica for " + cr.getObjectId() + " v" + cr.getVersion()
                            + " c" + cr.getChunkIndex() + " on node " + cr.getNodeId(), e);
        }
    }

    /**
     * Deletes physical replica files FIRST, then removes the replica row.
     * Never swallows cleanup failures and never drops rows for missing nodes without cleanup.
     */
    private void deleteReplicaAndFile(Replica r) {
        if (r.getNodeId().equals(nodeRegistryService.getSelfNodeId())) {
            localStorageService.deleteVersionFiles(r.getObjectId(), r.getVersion());
            replicaRepository.delete(r);
            return;
        }
        com.vault.node.model.Node targetNode = nodeRepository.findById(r.getNodeId())
                .orElseThrow(() -> new IllegalStateException(
                        "GC cannot clean physical replica for " + r.getObjectId() + " v" + r.getVersion()
                                + ": node " + r.getNodeId() + " missing from registry"));
        java.net.URI gcUri = org.springframework.web.util.UriComponentsBuilder
                .fromHttpUrl("http://" + targetNode.getAddress() + "/internal/gc")
                .queryParam("key", r.getObjectId())
                .queryParam("version", r.getVersion())
                .build()
                .encode()
                .toUri();
        try {
            internalWebClient.delete()
                    .uri(gcUri)
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .retrieve()
                    .toBodilessEntity()
                    .block();
        } catch (Exception e) {
            log.error("GC: Failed to clean remote physical replica for {} v{} on node {}",
                    r.getObjectId(), r.getVersion(), r.getNodeId(), e);
            throw new IllegalStateException(
                    "GC failed to clean physical replica for " + r.getObjectId() + " v" + r.getVersion()
                            + " on node " + r.getNodeId(), e);
        }
    }
}
