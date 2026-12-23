package com.vault.node.service;

import com.vault.common.model.ReplicaStatus;
import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.placement.ConsistentHashRing;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ReplicaRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@Slf4j
public class RebalanceService {

    private final MetadataService metadataService;
    private final NodeRegistryService nodeRegistryService;
    private final ConsistentHashRing hashRing;
    private final ReplicaRepository replicaRepository;
    private final ReadRepairService readRepairService;
    private final GarbageCollector garbageCollector;
    private final NodeState nodeState;
    private final ObjectChunkReplicaRepository objectChunkReplicaRepository;

    @Value("${vault.rebalance.rate-limit-objects-per-sec:10}")
    private int rateLimitObjectsPerSec = 10;

    @Value("${vault.rebalance.batch-size:0}")
    private int configuredBatchSize = 0;

    private volatile String lastCursor = "";

    public String getLastCursor() {
        return lastCursor;
    }

    public RebalanceService(
            MetadataService metadataService,
            NodeRegistryService nodeRegistryService,
            ConsistentHashRing hashRing,
            ReplicaRepository replicaRepository,
            ReadRepairService readRepairService,
            GarbageCollector garbageCollector,
            NodeState nodeState) {
        this(metadataService, nodeRegistryService, hashRing, replicaRepository,
                readRepairService, garbageCollector, nodeState, null);
    }

    @Autowired
    public RebalanceService(
            MetadataService metadataService,
            NodeRegistryService nodeRegistryService,
            ConsistentHashRing hashRing,
            ReplicaRepository replicaRepository,
            ReadRepairService readRepairService,
            GarbageCollector garbageCollector,
            NodeState nodeState,
            ObjectChunkReplicaRepository objectChunkReplicaRepository) {
        this.metadataService = metadataService;
        this.nodeRegistryService = nodeRegistryService;
        this.hashRing = hashRing;
        this.replicaRepository = replicaRepository;
        this.readRepairService = readRepairService;
        this.garbageCollector = garbageCollector;
        this.nodeState = nodeState;
        this.objectChunkReplicaRepository = objectChunkReplicaRepository;
    }

    @Scheduled(fixedDelayString = "${vault.rebalance.interval-ms:60000}", initialDelay = 30000)
    public void reconcile() {
        if (!nodeState.isLeader()) {
            return; // Only leader orchestrates rebalancing
        }

        List<Node> activeNodes = nodeRegistryService.getActiveNodes();
        if (activeNodes.isEmpty()) {
            return;
        }

        int maxActionsPerCycle = Math.max(1, rateLimitObjectsPerSec);
        int batchSize = configuredBatchSize > 0
                ? configuredBatchSize
                : Math.max(10, Math.min(250, maxActionsPerCycle * 5));

        List<ObjectMeta> activeBatch;
        try {
            activeBatch = metadataService.findActiveBatchAfterCursor(lastCursor, batchSize);
            if (activeBatch.isEmpty() && !lastCursor.isEmpty()) {
                lastCursor = "";
                activeBatch = metadataService.findActiveBatchAfterCursor("", batchSize);
            }
        } catch (com.vault.node.security.MetadataIntegrityException e) {
            log.error("Aborting rebalance cycle: metadata integrity verification failed");
            return;
        }
        if (activeBatch.isEmpty()) {
            return;
        }

        int actionsQueued = 0;
        int repairsQueued = 0;
        int removalsQueued = 0;
        boolean hitLimit = false;
        String processedLastKey = lastCursor;

        for (ObjectMeta obj : activeBatch) {
            if (actionsQueued >= maxActionsPerCycle) {
                hitLimit = true;
                log.info("Rebalance cycle reached per-cycle limit ({}); deferring remaining objects.", maxActionsPerCycle);
                break;
            }
            processedLastKey = obj.getObjectId();
            List<Node> shouldBeOn = hashRing.getTargetNodes(
                    obj.getObjectId(), obj.getDurabilityTier().getN(), obj.getDurabilityTier());
            Set<UUID> shouldBeOnIds = shouldBeOn.stream().map(Node::getNodeId).collect(Collectors.toSet());

            if (obj.isChunked() && objectChunkReplicaRepository != null) {
                List<ObjectChunk> chunks = metadataService.findOrderedChunks(obj.getObjectId(), obj.getVersion());
                for (ObjectChunk chunk : chunks) {
                    if (actionsQueued >= maxActionsPerCycle) {
                        break;
                    }
                    List<ObjectChunkReplica> currentChunkReplicas = objectChunkReplicaRepository
                            .findByObjectIdAndVersionAndChunkIndex(
                                    obj.getObjectId(), obj.getVersion(), chunk.getChunkIndex());
                    Set<UUID> actuallyOnIds = currentChunkReplicas.stream()
                            .filter(r -> r.getStatus() == ReplicaStatus.HEALTHY)
                            .map(ObjectChunkReplica::getNodeId)
                            .collect(Collectors.toSet());

                    for (Node target : shouldBeOn) {
                        if (actionsQueued >= maxActionsPerCycle) {
                            break;
                        }
                        if (!actuallyOnIds.contains(target.getNodeId())) {
                            readRepairService.repairChunk(
                                    obj.getObjectId(), obj.getVersion(), chunk.getChunkIndex(), target.getNodeId());
                            repairsQueued++;
                            actionsQueued++;
                        }
                    }

                    if (actionsQueued < maxActionsPerCycle && actuallyOnIds.size() >= obj.getDurabilityTier().getN()) {
                        for (ObjectChunkReplica cr : currentChunkReplicas) {
                            if (actionsQueued >= maxActionsPerCycle) {
                                break;
                            }
                            if (cr.getStatus() == ReplicaStatus.HEALTHY && !shouldBeOnIds.contains(cr.getNodeId())) {
                                try {
                                    garbageCollector.queueChunkRemoval(cr);
                                    removalsQueued++;
                                    actionsQueued++;
                                } catch (Exception e) {
                                    log.warn("Deferring extra chunk replica removal for {} v{} c{} on node {}: {}",
                                            cr.getObjectId(), cr.getVersion(), cr.getChunkIndex(), cr.getNodeId(), e.getMessage());
                                }
                            }
                        }
                    }
                }
                continue;
            }

            List<Replica> currentReplicas = replicaRepository.findByObjectIdAndVersion(obj.getObjectId(), obj.getVersion());
            Set<UUID> actuallyOnIds = currentReplicas.stream()
                    .filter(r -> r.getStatus() == ReplicaStatus.HEALTHY)
                    .map(Replica::getNodeId)
                    .collect(Collectors.toSet());

            // 1. Missing replicas -> trigger repair (rate-limited, deduplicated in ReadRepairService)
            for (Node target : shouldBeOn) {
                if (actionsQueued >= maxActionsPerCycle) {
                    break;
                }
                if (!actuallyOnIds.contains(target.getNodeId())) {
                    readRepairService.repair(obj.getObjectId(), obj.getVersion(), target.getNodeId());
                    repairsQueued++;
                    actionsQueued++;
                }
            }

            // 2. Extra replicas -> trigger garbage collection (only if we have enough healthy replicas)
            if (actionsQueued < maxActionsPerCycle && actuallyOnIds.size() >= obj.getDurabilityTier().getN()) {
                for (Replica r : currentReplicas) {
                    if (actionsQueued >= maxActionsPerCycle) {
                        break;
                    }
                    if (r.getStatus() == ReplicaStatus.HEALTHY && !shouldBeOnIds.contains(r.getNodeId())) {
                        try {
                            garbageCollector.queueRemoval(r);
                            removalsQueued++;
                            actionsQueued++;
                        } catch (Exception e) {
                            log.warn("Deferring extra replica removal for {} v{} on node {}: {}",
                                    r.getObjectId(), r.getVersion(), r.getNodeId(), e.getMessage());
                        }
                    }
                }
            }
        }

        if (hitLimit) {
            lastCursor = processedLastKey;
        } else if (activeBatch.size() < batchSize) {
            lastCursor = "";
        } else {
            lastCursor = activeBatch.get(activeBatch.size() - 1).getObjectId();
        }

        if (repairsQueued > 0 || removalsQueued > 0) {
            log.info("Rebalancing complete: {} repairs queued, {} removals queued.", repairsQueued, removalsQueued);
        }
    }
}
