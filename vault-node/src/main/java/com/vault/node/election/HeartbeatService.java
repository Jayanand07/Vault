package com.vault.node.election;

import com.vault.node.model.Node;
import com.vault.node.repository.ElectionRepository;
import com.vault.node.service.NodeRegistryService;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;

@Service
@Slf4j
public class HeartbeatService {

    private final ElectionRepository electionRepository;
    private final NodeRegistryService nodeRegistryService;
    private final NodeState nodeState;
    private final com.vault.node.service.FailurePredictionEngine failurePredictionEngine;
    private final WebClient heartbeatWebClient;

    public HeartbeatService(
            ElectionRepository electionRepository,
            NodeRegistryService nodeRegistryService,
            NodeState nodeState,
            com.vault.node.service.FailurePredictionEngine failurePredictionEngine,
            @Qualifier("heartbeatWebClient") WebClient heartbeatWebClient) {
        this.electionRepository = electionRepository;
        this.nodeRegistryService = nodeRegistryService;
        this.nodeState = nodeState;
        this.failurePredictionEngine = failurePredictionEngine;
        this.heartbeatWebClient = heartbeatWebClient;
    }

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @Value("${vault.election.suspect-threshold:3}")
    private int suspectThreshold = 3;

    @Value("${vault.election.down-threshold:6}")
    private int downThreshold = 6;

    @Value("${vault.election.healthy-recovery-threshold:5}")
    private int healthyRecoveryThreshold = 5;

    @Value("${vault.election.lease-duration-ms:5000}")
    private long leaseDurationMs = 5000L;

    private final java.util.Map<UUID, Integer> failureCounts = new ConcurrentHashMap<>();
    private final java.util.Map<UUID, Integer> healthyCounts = new ConcurrentHashMap<>();
    private final Set<UUID> inFlightPeers = ConcurrentHashMap.newKeySet();

    // Offload blocking JDBC status updates off Reactor Netty I/O event-loop threads.
    private final ExecutorService dbExecutor = Executors.newFixedThreadPool(2, runnable -> {
        Thread thread = new Thread(runnable, "vault-heartbeat-db");
        thread.setDaemon(true);
        return thread;
    });

    @PreDestroy
    public void shutdown() {
        dbExecutor.shutdownNow();
    }

    public void clearFailureCounts() {
        failureCounts.clear();
        healthyCounts.clear();
        inFlightPeers.clear();
    }

    @Scheduled(fixedRateString = "${vault.election.heartbeat-interval-ms:1000}")
    public void sendHeartbeats() {
        sendHeartbeatsAsync();
    }

    public CompletableFuture<Void> sendHeartbeatsAsync() {
        if (!nodeState.isLeader()) {
            return CompletableFuture.completedFuture(null); // Only leaders send heartbeats
        }

        // 1. Renew lease in Postgres
        Long currentTerm = null;
        try {
            currentTerm = electionRepository.renewLease(nodeRegistryService.getSelfNodeId());
        } catch (org.springframework.dao.DataAccessException e) {
            log.warn("Database unavailable. Cannot renew lease. Stepping down.");
        }

        if (currentTerm == null) {
            log.warn("Failed to renew lease in Postgres. Stepping down as leader.");
            UUID selfId = nodeRegistryService.getSelfNodeId();
            nodeState.markSteppedDown(selfId, nodeState.getCurrentTerm());
            try {
                ElectionRepository.ElectionStateRow state = electionRepository.getElectionState();
                if (state != null && !selfId.equals(state.leaderId)) {
                    nodeState.setLeaderId(state.leaderId, state.currentTerm);
                } else {
                    nodeState.setLeaderId(null, nodeState.getCurrentTerm());
                }
            } catch (Exception e) {
                nodeState.setLeaderId(null, nodeState.getCurrentTerm());
            }
            return CompletableFuture.completedFuture(null);
        }
        nodeState.setLeaderId(nodeRegistryService.getSelfNodeId(), currentTerm, leaseDurationMs);

        // 2. Broadcast heartbeat to all non-decommissioned nodes (including DOWN for recovery)
        final long heartbeatTerm = currentTerm;
        List<Node> others = nodeRegistryService.getMonitoredNodes().stream()
                .filter(n -> !n.getNodeId().equals(nodeRegistryService.getSelfNodeId()))
                .toList();

        List<CompletableFuture<Void>> futures = others.stream().map(node -> {
            UUID peerId = node.getNodeId();
            if (!inFlightPeers.add(peerId)) {
                log.debug("Skipping heartbeat to {} because a previous probe is still in flight", node.getAddress());
                return CompletableFuture.<Void>completedFuture(null);
            }
            long startTime = System.currentTimeMillis();
            CompletableFuture<Void> done = new CompletableFuture<>();
            heartbeatWebClient.post()
                    .uri("http://" + node.getAddress() + "/internal/heartbeat?term=" + heartbeatTerm + "&leaderId=" + nodeRegistryService.getSelfNodeId())
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .retrieve()
                    .toBodilessEntity()
                    .subscribe(
                            response -> {
                                long latency = System.currentTimeMillis() - startTime;
                                runHeartbeatDbTask(peerId, done, () -> {
                                    failurePredictionEngine.recordLatency(peerId.toString(), latency);
                                    Integer previous = failureCounts.put(peerId, 0);
                                    int consecutiveHealthy = healthyCounts.merge(peerId, 1, Integer::sum);
                                    com.vault.common.model.NodeStatus currentStatus = node.getStatus();
                                    if (currentStatus == com.vault.common.model.NodeStatus.DEGRADED) {
                                        if (consecutiveHealthy >= Math.max(1, healthyRecoveryThreshold)) {
                                            nodeRegistryService.markNodeUp(peerId);
                                            healthyCounts.put(peerId, 0);
                                        }
                                    } else if ((previous != null && previous > 0)
                                            || currentStatus != com.vault.common.model.NodeStatus.UP) {
                                        nodeRegistryService.markNodeUp(peerId);
                                    }
                                });
                            },
                            error -> runHeartbeatDbTask(peerId, done, () -> {
                                healthyCounts.put(peerId, 0);
                                int failures = failureCounts.merge(peerId, 1, Integer::sum);
                                log.debug("Failed to send heartbeat to {}: {} (count: {})",
                                        node.getAddress(), error.getMessage(), failures);
                                if (failures >= downThreshold) {
                                    nodeRegistryService.markNodeDown(peerId);
                                } else if (failures >= suspectThreshold) {
                                    nodeRegistryService.markNodeSuspect(peerId);
                                }
                            })
                    );
            return done;
        }).toList();
        return CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]));
    }

    private void runHeartbeatDbTask(UUID peerId, CompletableFuture<Void> done, Runnable dbTask) {
        try {
            dbExecutor.execute(() -> {
                try {
                    dbTask.run();
                } catch (Exception e) {
                    log.warn("Heartbeat DB update failed for peer {}: {}", peerId, e.getMessage());
                } finally {
                    inFlightPeers.remove(peerId);
                    done.complete(null);
                }
            });
        } catch (RejectedExecutionException e) {
            inFlightPeers.remove(peerId);
            done.complete(null);
        }
    }
}
