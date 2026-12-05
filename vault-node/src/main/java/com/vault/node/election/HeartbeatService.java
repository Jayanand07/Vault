package com.vault.node.election;

import com.vault.node.model.Node;
import com.vault.node.repository.ElectionRepository;
import com.vault.node.service.NodeRegistryService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.List;
import java.util.concurrent.CompletableFuture;

@Service
@RequiredArgsConstructor
@Slf4j
public class HeartbeatService {

    private final ElectionRepository electionRepository;
    private final NodeRegistryService nodeRegistryService;
    private final NodeState nodeState;
    private final com.vault.node.service.FailurePredictionEngine failurePredictionEngine;
    private final WebClient internalWebClient;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @Value("${vault.election.suspect-threshold:3}")
    private int suspectThreshold = 3;

    @Value("${vault.election.down-threshold:6}")
    private int downThreshold = 6;

    private final java.util.Map<java.util.UUID, Integer> failureCounts = new java.util.concurrent.ConcurrentHashMap<>();

    public void clearFailureCounts() {
        failureCounts.clear();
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
            try {
                ElectionRepository.ElectionStateRow state = electionRepository.getElectionState();
                if (state != null) {
                    nodeState.setLeaderId(state.leaderId, state.currentTerm);
                } else {
                    nodeState.setLeaderId(null, nodeState.getCurrentTerm());
                }
            } catch (Exception e) {
                nodeState.setLeaderId(null, nodeState.getCurrentTerm());
            }
            return CompletableFuture.completedFuture(null);
        }

        // 2. Broadcast heartbeat to all non-decommissioned nodes (including DOWN for recovery)
        final long heartbeatTerm = currentTerm;
        List<Node> others = nodeRegistryService.getMonitoredNodes().stream()
                .filter(n -> !n.getNodeId().equals(nodeRegistryService.getSelfNodeId()))
                .toList();

        List<CompletableFuture<Void>> futures = others.stream().map(node -> {
            long startTime = System.currentTimeMillis();
            CompletableFuture<Void> done = new CompletableFuture<>();
            internalWebClient.post()
                    .uri("http://" + node.getAddress() + "/internal/heartbeat?term=" + heartbeatTerm + "&leaderId=" + nodeRegistryService.getSelfNodeId())
                    .header("X-Vault-Node-Secret", nodeSecret)
                    .retrieve()
                    .toBodilessEntity()
                    .subscribe(
                            response -> {
                                try {
                                    long latency = System.currentTimeMillis() - startTime;
                                    failurePredictionEngine.recordLatency(node.getNodeId().toString(), latency);

                                    Integer failures = failureCounts.getOrDefault(node.getNodeId(), 0);
                                    if (failures > 0 || node.getStatus() != com.vault.common.model.NodeStatus.UP) {
                                        failureCounts.put(node.getNodeId(), 0);
                                        nodeRegistryService.markNodeUp(node.getNodeId());
                                    }
                                } finally {
                                    done.complete(null);
                                }
                            },
                            error -> {
                                try {
                                    int failures = failureCounts.getOrDefault(node.getNodeId(), 0) + 1;
                                    failureCounts.put(node.getNodeId(), failures);
                                    log.debug("Failed to send heartbeat to {}: {} (count: {})", node.getAddress(), error.getMessage(), failures);
                                    if (failures >= downThreshold) {
                                        nodeRegistryService.markNodeDown(node.getNodeId());
                                    } else if (failures >= suspectThreshold) {
                                        nodeRegistryService.markNodeSuspect(node.getNodeId());
                                    }
                                } finally {
                                    done.complete(null);
                                }
                            }
                    );
            return done;
        }).toList();
        return CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]));
    }
}
