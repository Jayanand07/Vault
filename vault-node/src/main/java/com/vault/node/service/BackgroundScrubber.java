package com.vault.node.service;

import com.vault.common.model.ReplicaStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.common.util.ObjectKey;
import com.vault.node.model.ObjectChunkId;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.Replica;
import com.vault.node.model.ReplicaId;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ReplicaRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
@Slf4j
public class BackgroundScrubber {

    private final LocalStorageService localStorageService;
    private final ReplicaRepository replicaRepository;
    private final NodeRegistryService nodeRegistryService;
    private final ReadRepairService readRepairService;
    private final CorruptionGenealogyTracker corruptionGenealogyTracker;
    private final com.vault.node.repository.ObjectMetaRepository objectMetaRepository;
    private final com.vault.node.security.MetadataIntegrityService metadataIntegrityService;
    private final ObjectChunkRepository objectChunkRepository;
    private final ObjectChunkReplicaRepository objectChunkReplicaRepository;

    @Value("${vault.repair.orphan-grace-seconds:60}")
    private long orphanGraceSeconds = 60L;

    public BackgroundScrubber(
            LocalStorageService localStorageService,
            ReplicaRepository replicaRepository,
            NodeRegistryService nodeRegistryService,
            ReadRepairService readRepairService,
            CorruptionGenealogyTracker corruptionGenealogyTracker,
            com.vault.node.repository.ObjectMetaRepository objectMetaRepository,
            com.vault.node.security.MetadataIntegrityService metadataIntegrityService) {
        this(localStorageService, replicaRepository, nodeRegistryService, readRepairService,
                corruptionGenealogyTracker, objectMetaRepository, metadataIntegrityService, null, null);
    }

    @Autowired
    public BackgroundScrubber(
            LocalStorageService localStorageService,
            ReplicaRepository replicaRepository,
            NodeRegistryService nodeRegistryService,
            ReadRepairService readRepairService,
            CorruptionGenealogyTracker corruptionGenealogyTracker,
            com.vault.node.repository.ObjectMetaRepository objectMetaRepository,
            com.vault.node.security.MetadataIntegrityService metadataIntegrityService,
            ObjectChunkRepository objectChunkRepository,
            ObjectChunkReplicaRepository objectChunkReplicaRepository) {
        this.localStorageService = localStorageService;
        this.replicaRepository = replicaRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.readRepairService = readRepairService;
        this.corruptionGenealogyTracker = corruptionGenealogyTracker;
        this.objectMetaRepository = objectMetaRepository;
        this.metadataIntegrityService = metadataIntegrityService;
        this.objectChunkRepository = objectChunkRepository;
        this.objectChunkReplicaRepository = objectChunkReplicaRepository;
    }

    // Run every 6 hours (21600000 ms) by default
    @Scheduled(fixedDelayString = "${vault.repair.scrub-interval-ms:21600000}")
    public void scrub() {
        List<Path> files = localStorageService.listAllDataFiles();
        log.info("Starting background scrub. Found {} files.", files.size());

        UUID selfId = nodeRegistryService.getSelfNodeId();
        java.util.Map<String, Replica> replicaLookup = loadReplicaLookup(selfId);
        java.util.Map<String, ObjectChunkReplica> chunkLookup = loadChunkReplicaLookup(selfId);

        int checked = 0;
        int corrupt = 0;
        int orphaned = 0;

        for (Path file : files) {
            checked++;
            try {
                // filename format: {sha256(objectId)}.v{version}.dat OR {sha256(objectId)}.v{version}.c{chunkIndex}.dat
                String fileName = file.getFileName().toString();
                if (!fileName.endsWith(".dat")) continue;

                String baseName = fileName.substring(0, fileName.length() - 4); // remove .dat
                int cIndex = baseName.lastIndexOf(".c");
                int vIndex = baseName.lastIndexOf(".v");
                if (vIndex == -1) continue;

                long version;
                Integer chunkIndex = null;
                if (cIndex > vIndex) {
                    version = Long.parseLong(baseName.substring(vIndex + 2, cIndex));
                    chunkIndex = Integer.parseInt(baseName.substring(cIndex + 2));
                } else {
                    version = Long.parseLong(baseName.substring(vIndex + 2));
                }

                boolean isEncrypted = com.vault.node.security.EnvelopeCipher.isEncryptedFile(file);
                String actualChecksum = isEncrypted ? null : ChecksumUtil.sha256File(file);

                if (chunkIndex != null) {
                    ObjectChunkReplica chunkReplica = chunkLookup.get(fileName);
                    if (chunkReplica == null) {
                        if (isWithinOrphanGrace(file)) {
                            continue;
                        }
                        // Re-query DB before deleting so live files written during a long scrub are never removed
                        chunkLookup = loadChunkReplicaLookup(selfId);
                        chunkReplica = chunkLookup.get(fileName);
                        if (chunkReplica == null) {
                            if (isWithinOrphanGrace(file)) {
                                continue;
                            }
                            orphaned++;
                            deleteOrphanedFile(file);
                            continue;
                        }
                    }
                    String objectId = chunkReplica.getObjectId();
                    if (!verifyObjectMetaForScrub(objectId, version)) {
                        continue;
                    }
                    Optional<com.vault.node.model.ObjectMeta> metaOpt = objectMetaRepository.findById(
                            new com.vault.node.model.ObjectMetaId(objectId, version));
                    boolean missingChunkRow = objectChunkRepository != null
                            && objectChunkRepository.findById(new ObjectChunkId(objectId, version, chunkIndex)).isEmpty();
                    if (metaOpt.isEmpty()
                            || metaOpt.get().getStatus() == com.vault.common.model.ObjectStatus.TOMBSTONED
                            || metaOpt.get().getStatus() == com.vault.common.model.ObjectStatus.FAILED
                            || missingChunkRow) {
                        log.info("Scrubber found chunk file for TOMBSTONED/FAILED/missing metadata: {}", file);
                        try {
                            objectChunkReplicaRepository.delete(chunkReplica);
                            Files.deleteIfExists(file);
                        } catch (Exception e) {
                            log.error("Failed to clean stale chunk replica: {}", file, e);
                        }
                        continue;
                    }
                    if (isEncrypted) {
                        try {
                            LocalStorageService.DigestResult d =
                                    localStorageService.computeDigest(objectId, version, chunkIndex);
                            actualChecksum = d != null ? d.sha256() : "MISSING";
                        } catch (LocalStorageService.CorruptReplicaException cre) {
                            actualChecksum = "CORRUPT_AEAD";
                        }
                    }
                    if (!actualChecksum.equals(chunkReplica.getChecksumSha256())) {
                        corrupt++;
                        log.error("Scrubber found CORRUPT chunk file: {}. Expected {}, got {}",
                                file, chunkReplica.getChecksumSha256(), actualChecksum);
                        chunkReplica.setStatus(ReplicaStatus.CORRUPT);
                        objectChunkReplicaRepository.save(chunkReplica);
                        replicaRepository.findById(new ReplicaId(objectId, version, selfId)).ifPresent(parent -> {
                            parent.setStatus(ReplicaStatus.CORRUPT);
                            replicaRepository.save(parent);
                        });
                        corruptionGenealogyTracker.recordCorruption(objectId, selfId, selfId);
                        readRepairService.repairChunk(objectId, version, chunkIndex, selfId);
                    }
                    continue;
                }

                // Legacy single-file scrub path
                Optional<Replica> replicaOpt = Optional.ofNullable(replicaLookup.get(fileName));

                if (replicaOpt.isEmpty()) {
                    if (isWithinOrphanGrace(file)) {
                        continue;
                    }
                    // Re-query DB before deleting so live files written during a long scrub are never removed
                    replicaLookup = loadReplicaLookup(selfId);
                    replicaOpt = Optional.ofNullable(replicaLookup.get(fileName));
                    if (replicaOpt.isEmpty()) {
                        if (isWithinOrphanGrace(file)) {
                            continue;
                        }
                        orphaned++;
                        deleteOrphanedFile(file);
                        continue;
                    }
                }

                Replica replica = replicaOpt.get();
                if (!verifyObjectMetaForScrub(replica.getObjectId(), version)) {
                    continue;
                }

                Optional<com.vault.node.model.ObjectMeta> metaOpt = objectMetaRepository.findById(
                    new com.vault.node.model.ObjectMetaId(replica.getObjectId(), version));

                if (metaOpt.isEmpty()
                        || metaOpt.get().getStatus() == com.vault.common.model.ObjectStatus.TOMBSTONED
                        || metaOpt.get().getStatus() == com.vault.common.model.ObjectStatus.FAILED) {
                    log.info("Scrubber found file for TOMBSTONED/FAILED/missing metadata (offline during delete): {}", file);
                    try {
                        replicaRepository.delete(replica);
                        Files.deleteIfExists(file);
                        log.info("Cleaned up stale replica and file for {}", replica.getObjectId());
                    } catch (Exception e) {
                        log.error("Failed to clean stale replica: {}", file, e);
                    }
                    continue;
                }

                if (isEncrypted) {
                    try {
                        LocalStorageService.DigestResult d =
                                localStorageService.computeDigest(replica.getObjectId(), version, null);
                        actualChecksum = d != null ? d.sha256() : "MISSING";
                    } catch (LocalStorageService.CorruptReplicaException cre) {
                        actualChecksum = "CORRUPT_AEAD";
                    }
                }
                if (!actualChecksum.equals(replica.getChecksumSha256())) {
                    corrupt++;
                    log.error("Scrubber found CORRUPT file: {}. Expected {}, got {}", file, replica.getChecksumSha256(), actualChecksum);
                    
                    replica.setStatus(ReplicaStatus.CORRUPT);
                    replicaRepository.save(replica);
                    
                    corruptionGenealogyTracker.recordCorruption(replica.getObjectId(), selfId, selfId);
                    readRepairService.repair(replica.getObjectId(), version, selfId);
                }

            } catch (Exception e) {
                log.error("Scrubber encountered error checking file {}", file, e);
            }
        }

        int missing = markMissingReplicas(replicaLookup.values(), chunkLookup.values());
        log.info("Scrub complete: checked={}, corrupt={}, orphaned={}, missing={}", checked, corrupt, orphaned, missing);
    }

    private int markMissingReplicas(
            java.util.Collection<Replica> replicas, java.util.Collection<ObjectChunkReplica> chunkReplicas) {
        int missing = 0;
        for (Replica r : replicas) {
            if (r.getStatus() != ReplicaStatus.HEALTHY || "TOMBSTONE".equals(r.getChecksumSha256())
                    || !localStorageService.isDataFileMissing(r.getObjectId(), r.getVersion(), null)
                    || (objectChunkRepository != null
                            && !objectChunkRepository.findOrderedChunks(r.getObjectId(), r.getVersion()).isEmpty())
                    || !replicaRepository.existsById(new ReplicaId(r.getObjectId(), r.getVersion(), r.getNodeId()))) {
                continue;
            }
            try {
                r.setStatus(ReplicaStatus.MISSING);
                replicaRepository.save(r);
                missing++;
            } catch (Exception e) {
                log.debug("Row for {} v{} changed during scrub: {}", r.getObjectId(), r.getVersion(), e.getMessage());
            }
        }
        if (objectChunkReplicaRepository != null) {
            for (ObjectChunkReplica cr : chunkReplicas) {
                if (cr.getStatus() == ReplicaStatus.HEALTHY && localStorageService.isDataFileMissing(
                        cr.getObjectId(), cr.getVersion(), cr.getChunkIndex())
                        && objectChunkReplicaRepository.existsById(new com.vault.node.model.ObjectChunkReplicaId(
                                cr.getObjectId(), cr.getVersion(), cr.getChunkIndex(), cr.getNodeId()))) {
                    try {
                        cr.setStatus(ReplicaStatus.MISSING);
                        objectChunkReplicaRepository.save(cr);
                        missing++;
                    } catch (Exception e) {
                        log.debug("Row for {} v{} c{} changed during scrub: {}",
                                cr.getObjectId(), cr.getVersion(), cr.getChunkIndex(), e.getMessage());
                    }
                }
            }
        }
        return missing;
    }

    private java.util.Map<String, Replica> loadReplicaLookup(UUID selfId) {
        java.util.Map<String, Replica> lookup = new java.util.HashMap<>();
        for (Replica r : replicaRepository.findByNodeId(selfId)) {
            lookup.put(ObjectKey.storageFileName(r.getObjectId(), r.getVersion()), r);
        }
        return lookup;
    }

    private java.util.Map<String, ObjectChunkReplica> loadChunkReplicaLookup(UUID selfId) {
        java.util.Map<String, ObjectChunkReplica> lookup = new java.util.HashMap<>();
        if (objectChunkReplicaRepository != null) {
            for (ObjectChunkReplica cr : objectChunkReplicaRepository.findByNodeId(selfId)) {
                lookup.put(ObjectKey.chunkFileName(cr.getObjectId(), cr.getVersion(), cr.getChunkIndex()), cr);
            }
        }
        return lookup;
    }

    private boolean isWithinOrphanGrace(Path file) throws java.io.IOException {
        Instant mtime = Files.getLastModifiedTime(file).toInstant();
        if (orphanGraceSeconds > 0 && mtime.isAfter(Instant.now().minusSeconds(orphanGraceSeconds))) {
            log.debug("Skipping recently written file {} within {}s orphan grace window", file, orphanGraceSeconds);
            return true;
        }
        return false;
    }

    private void deleteOrphanedFile(Path file) {
        log.warn("Scrubber found orphaned file (no metadata): {}", file);
        try {
            Files.deleteIfExists(file);
            log.info("Deleted orphaned file: {}", file);
        } catch (Exception e) {
            log.error("Failed to delete orphaned file: {}", file);
        }
    }

    private boolean verifyObjectMetaForScrub(String objectId, long version) {
        Optional<com.vault.node.model.ObjectMeta> metaOpt = objectMetaRepository.findById(
                new com.vault.node.model.ObjectMetaId(objectId, version));
        if (metaOpt.isPresent()) {
            try {
                metadataIntegrityService.verifyOrThrow(metaOpt.get());
            } catch (com.vault.node.security.MetadataIntegrityException integrityEx) {
                log.error("Scrubber refusing to trust or delete replica {} v{} due to metadata integrity failure",
                        objectId, version);
                return false;
            }
        }
        return true;
    }
}
