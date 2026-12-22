package com.vault.node.service;

import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectChunkReplicaId;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.model.Replica;
import com.vault.node.model.ReplicaId;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;

@Service
@Slf4j
public class ReadRepairService {

    private final ReplicaRepository replicaRepository;
    private final NodeRepository nodeRepository;
    private final LocalStorageService localStorageService;
    private final NodeRegistryService nodeRegistryService;
    private final WebClient internalWebClient;
    private final PeerObjectClient peerObjectClient;
    private final NodeState nodeState;
    private final com.vault.node.metrics.VaultMetrics vaultMetrics;
    private final ObjectChunkRepository objectChunkRepository;
    private final ObjectChunkReplicaRepository objectChunkReplicaRepository;
    private final ObjectMetaRepository objectMetaRepository;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @Value("${vault.repair.max-concurrent-repairs:5}")
    private int maxConcurrentRepairs = 5;

    public ReadRepairService(
            ReplicaRepository replicaRepository,
            NodeRepository nodeRepository,
            LocalStorageService localStorageService,
            NodeRegistryService nodeRegistryService,
            WebClient internalWebClient,
            PeerObjectClient peerObjectClient,
            NodeState nodeState,
            com.vault.node.metrics.VaultMetrics vaultMetrics) {
        this(replicaRepository, nodeRepository, localStorageService, nodeRegistryService,
                internalWebClient, peerObjectClient, nodeState, vaultMetrics,
                null, null, null);
    }

    @Autowired
    public ReadRepairService(
            ReplicaRepository replicaRepository,
            NodeRepository nodeRepository,
            LocalStorageService localStorageService,
            NodeRegistryService nodeRegistryService,
            WebClient internalWebClient,
            PeerObjectClient peerObjectClient,
            NodeState nodeState,
            com.vault.node.metrics.VaultMetrics vaultMetrics,
            ObjectChunkRepository objectChunkRepository,
            ObjectChunkReplicaRepository objectChunkReplicaRepository,
            ObjectMetaRepository objectMetaRepository) {
        this.replicaRepository = replicaRepository;
        this.nodeRepository = nodeRepository;
        this.localStorageService = localStorageService;
        this.nodeRegistryService = nodeRegistryService;
        this.internalWebClient = internalWebClient;
        this.peerObjectClient = peerObjectClient;
        this.nodeState = nodeState;
        this.vaultMetrics = vaultMetrics;
        this.objectChunkRepository = objectChunkRepository;
        this.objectChunkReplicaRepository = objectChunkReplicaRepository;
        this.objectMetaRepository = objectMetaRepository;
    }

    private final Set<String> inFlightRepairs = ConcurrentHashMap.newKeySet();
    private volatile Semaphore repairSemaphore;

    private Semaphore getRepairSemaphore() {
        Semaphore sem = this.repairSemaphore;
        if (sem == null) {
            synchronized (this) {
                sem = this.repairSemaphore;
                if (sem == null) {
                    sem = new Semaphore(Math.max(1, maxConcurrentRepairs));
                    this.repairSemaphore = sem;
                }
            }
        }
        return sem;
    }

    @Async
    public void repair(String objectId, long expectedVersion, UUID brokenNodeId) {
        if (objectChunkRepository != null) {
            List<ObjectChunk> chunks = objectChunkRepository.findOrderedChunks(objectId, expectedVersion);
            if (!chunks.isEmpty()) {
                for (ObjectChunk chunk : chunks) {
                    scheduleRepair(objectId, expectedVersion, chunk.getChunkIndex(), brokenNodeId);
                }
                return;
            }
        }
        scheduleRepair(objectId, expectedVersion, null, brokenNodeId);
    }

    @Async
    public void repairChunk(String objectId, long expectedVersion, int chunkIndex, UUID brokenNodeId) {
        scheduleRepair(objectId, expectedVersion, chunkIndex, brokenNodeId);
    }

    private void scheduleRepair(String objectId, long expectedVersion, Integer chunkIndex, UUID brokenNodeId) {
        String inFlightKey = chunkIndex == null
                ? (objectId + "|v" + expectedVersion + "|" + brokenNodeId)
                : (objectId + "|v" + expectedVersion + "|c" + chunkIndex + "|" + brokenNodeId);
        if (!inFlightRepairs.add(inFlightKey)) {
            log.debug("Skipping duplicate in-flight repair for {} v{} on node {}", objectId, expectedVersion, brokenNodeId);
            return;
        }
        Semaphore sem = getRepairSemaphore();
        if (!sem.tryAcquire()) {
            inFlightRepairs.remove(inFlightKey);
            log.debug("Deferring repair for {} v{} on node {}: max-concurrent-repairs ({}) reached",
                    objectId, expectedVersion, brokenNodeId, maxConcurrentRepairs);
            return;
        }
        try {
            executeRepair(objectId, expectedVersion, chunkIndex, brokenNodeId);
        } finally {
            sem.release();
            inFlightRepairs.remove(inFlightKey);
        }
    }

    private void executeRepair(String objectId, long expectedVersion, Integer chunkIndex, UUID brokenNodeId) {
        String label = chunkIndex == null
                ? (objectId + " v" + expectedVersion)
                : (objectId + " v" + expectedVersion + " c" + chunkIndex);
        log.info("Starting background read-repair for {} on node {}", label, brokenNodeId);
        vaultMetrics.incrementRepairs();

        List<java.util.Map.Entry<UUID, String>> healthyCandidates = new java.util.ArrayList<>();
        if (chunkIndex != null && objectChunkReplicaRepository != null) {
            for (ObjectChunkReplica cr : objectChunkReplicaRepository
                    .findByObjectIdAndVersionAndChunkIndex(objectId, expectedVersion, chunkIndex)) {
                if (cr.getStatus() == ReplicaStatus.HEALTHY && !cr.getNodeId().equals(brokenNodeId)) {
                    healthyCandidates.add(java.util.Map.entry(cr.getNodeId(), cr.getChecksumSha256()));
                }
            }
        } else {
            for (Replica r : replicaRepository.findByObjectIdAndVersion(objectId, expectedVersion)) {
                if (r.getStatus() == ReplicaStatus.HEALTHY && !r.getNodeId().equals(brokenNodeId)) {
                    healthyCandidates.add(java.util.Map.entry(r.getNodeId(), r.getChecksumSha256()));
                }
            }
        }

        if (healthyCandidates.isEmpty()) {
            log.error("Read repair failed for {}: no healthy replicas found!", label);
            return;
        }

        Path stagedFile = null;
        Node sourceNode = null;
        String expectedChecksum = null;
        for (java.util.Map.Entry<UUID, String> candidate : healthyCandidates) {
            Node candidateNode = nodeRepository.findById(candidate.getKey()).orElse(null);
            if (candidateNode == null) {
                log.warn("Read repair skipping source node {} for {}: missing from DB", candidate.getKey(), label);
                continue;
            }
            PeerObjectClient.FetchResult fetch = chunkIndex == null
                    ? peerObjectClient.fetchVerifiedToTempFile(
                            candidateNode, objectId, expectedVersion, candidate.getValue(), -1L)
                    : peerObjectClient.fetchVerifiedChunkToTempFile(
                            candidateNode, objectId, expectedVersion, chunkIndex, candidate.getValue(), -1L);
            if (fetch.status() == PeerObjectClient.FetchStatus.VERIFIED && fetch.tempFile() != null) {
                stagedFile = fetch.tempFile();
                sourceNode = candidateNode;
                expectedChecksum = candidate.getValue();
                break;
            }
            log.warn("Read repair candidate {} failed verification for {} ({}); trying next healthy replica",
                    candidateNode.getAddress(), label, fetch.status());
        }
        if (stagedFile == null || sourceNode == null || expectedChecksum == null) {
            log.error("Read repair aborted for {}: all {} healthy source candidates failed verification",
                    label, healthyCandidates.size());
            return;
        }

        try {

            if (brokenNodeId.equals(nodeRegistryService.getSelfNodeId())) {
                try (InputStream stagedStream = Files.newInputStream(stagedFile)) {
                    if (chunkIndex == null) {
                        localStorageService.replaceCorrupt(objectId, expectedVersion, expectedChecksum, stagedStream);
                    } else {
                        localStorageService.replaceCorruptChunk(
                                objectId, expectedVersion, chunkIndex, expectedChecksum, stagedStream);
                    }
                }

                if (chunkIndex == null) {
                    saveWholeReplicaHealthy(objectId, expectedVersion, brokenNodeId, expectedChecksum);
                } else if (objectChunkReplicaRepository != null) {
                    ObjectChunkReplica cr = objectChunkReplicaRepository
                            .findById(new ObjectChunkReplicaId(objectId, expectedVersion, chunkIndex, brokenNodeId))
                            .orElseGet(() -> {
                                ObjectChunkReplica nr = new ObjectChunkReplica();
                                nr.setObjectId(objectId);
                                nr.setVersion(expectedVersion);
                                nr.setChunkIndex(chunkIndex);
                                nr.setNodeId(brokenNodeId);
                                return nr;
                            });
                    cr.setChecksumSha256(expectedChecksum);
                    cr.setStatus(ReplicaStatus.HEALTHY);
                    cr.setVerifiedAt(OffsetDateTime.now());
                    objectChunkReplicaRepository.save(cr);

                    if (objectChunkRepository != null && objectMetaRepository != null) {
                        ObjectMeta meta = objectMetaRepository.findById(new ObjectMetaId(objectId, expectedVersion)).orElse(null);
                        if (meta != null && meta.getStatus() == ObjectStatus.ACTIVE) {
                            int needed = objectChunkRepository.findOrderedChunks(objectId, expectedVersion).size();
                            long healthyChunks = objectChunkReplicaRepository
                                    .findByObjectIdAndVersionAndNodeId(objectId, expectedVersion, brokenNodeId)
                                    .stream()
                                    .filter(c -> c.getStatus() == ReplicaStatus.HEALTHY)
                                    .count();
                            if (needed > 0 && healthyChunks >= needed) {
                                saveWholeReplicaHealthy(objectId, expectedVersion, brokenNodeId, meta.getChecksumSha256());
                            }
                        }
                    }
                }
                log.info("Successfully repaired {} locally after temp staging and SHA-256 verification.", label);
            } else {
                Node targetNode = nodeRepository.findById(brokenNodeId).orElse(null);
                if (targetNode != null) {
                    long currentTerm = nodeState.getCurrentTerm();
                    var req = internalWebClient.post()
                            .uri("http://" + targetNode.getAddress() + "/internal/repair-push")
                            .header("X-Vault-Node-Secret", nodeSecret)
                            .header("X-Vault-Checksum", expectedChecksum)
                            .header("X-Vault-Version", String.valueOf(expectedVersion))
                            .header("X-Vault-Term", String.valueOf(currentTerm))
                            .header("X-Vault-Object-Id", objectId);
                    if (chunkIndex != null) {
                        req = req.header("X-Vault-Chunk-Index", String.valueOf(chunkIndex));
                    }
                    req.bodyValue(PeerObjectClient.resourceForFile(stagedFile))
                            .retrieve()
                            .toBodilessEntity()
                            .block();
                    log.info("Successfully pushed verified replica of {} (term {}) to {} via /internal/repair-push",
                            label, currentTerm, targetNode.getAddress());
                }
            }
        } catch (Exception e) {
            log.error("Read repair failed for {} from node {}", label, sourceNode.getAddress(), e);
        } finally {
            PeerObjectClient.deleteQuietly(stagedFile);
        }
    }

    private void saveWholeReplicaHealthy(String objectId, long version, UUID nodeId, String checksum) {
        Replica r = replicaRepository.findById(new ReplicaId(objectId, version, nodeId))
                .orElseGet(() -> {
                    Replica newRep = new Replica();
                    newRep.setObjectId(objectId);
                    newRep.setVersion(version);
                    newRep.setNodeId(nodeId);
                    return newRep;
                });
        r.setChecksumSha256(checksum);
        r.setStatus(ReplicaStatus.HEALTHY);
        r.setVerifiedAt(OffsetDateTime.now());
        replicaRepository.save(r);
    }
}
