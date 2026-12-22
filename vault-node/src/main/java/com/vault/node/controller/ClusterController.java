package com.vault.node.controller;

import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.service.NodeRegistryService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/cluster")
@RequiredArgsConstructor
public class ClusterController {

    private final NodeState nodeState;
    private final NodeRegistryService nodeRegistryService;

    @Value("${vault.node.data-dir:}")
    private String dataDirStr;

    @GetMapping("/status")
    public ResponseEntity<?> getClusterStatus() {
        List<Node> monitored = nodeRegistryService.getMonitoredNodes();
        List<Node> activeNodes = nodeRegistryService.getActiveNodes();
        UUID leaderId = nodeState.getLeaderId();
        UUID selfId = nodeRegistryService.getSelfNodeId();

        long[] selfDisk = readDiskStats();
        List<Map<String, Object>> nodes = monitored.stream()
                .map(node -> {
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("nodeId", node.getNodeId().toString());
                    entry.put("address", node.getAddress());
                    entry.put("status", node.getStatus() != null ? node.getStatus().name() : "UNKNOWN");
                    entry.put("isLeader", leaderId != null && leaderId.equals(node.getNodeId()));
                    entry.put("isSelf", selfId != null && selfId.equals(node.getNodeId()));
                    entry.put("lastHeartbeat", node.getLastHeartbeat() != null ? node.getLastHeartbeat().toString() : null);
                    if (selfId != null && selfId.equals(node.getNodeId()) && selfDisk != null) {
                        entry.put("diskUsableBytes", selfDisk[0]);
                        entry.put("diskTotalBytes", selfDisk[1]);
                    }
                    return entry;
                })
                .toList();

        int activeCount = activeNodes.size();
        int standardWriteQuorum = 2;

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("leaderId", leaderId != null ? leaderId.toString() : "UNKNOWN");
        payload.put("leaderAddress", nodeState.getLeaderAddress() != null ? nodeState.getLeaderAddress() : "UNKNOWN");
        payload.put("term", nodeState.getCurrentTerm());
        payload.put("nodes", nodes);
        payload.put("activeNodeCount", activeCount);
        payload.put("totalNodeCount", nodes.size());
        payload.put("quorumRequired", standardWriteQuorum);
        payload.put("quorumSatisfied", activeCount >= standardWriteQuorum);
        return ResponseEntity.ok(payload);
    }

    @GetMapping("/leader")
    public ResponseEntity<?> getLeader() {
        if (nodeState.getLeaderId() == null) {
            return com.vault.node.security.ErrorResponses.entity(
                    org.springframework.http.HttpStatus.SERVICE_UNAVAILABLE,
                    "SERVICE_UNAVAILABLE",
                    "No leader currently elected");
        }

        return ResponseEntity.ok(Map.of(
                "leaderId", nodeState.getLeaderId().toString(),
                "leaderAddress", nodeState.getLeaderAddress() != null ? nodeState.getLeaderAddress() : "UNKNOWN"
        ));
    }

    private long[] readDiskStats() {
        try {
            String dir = (dataDirStr != null && !dataDirStr.isBlank())
                    ? dataDirStr
                    : System.getProperty("java.io.tmpdir");
            if (dir == null || dir.isBlank()) {
                return null;
            }
            Path path = Path.of(dir).toAbsolutePath();
            while (path != null && !Files.exists(path)) {
                path = path.getParent();
            }
            if (path == null) {
                return null;
            }
            FileStore store = Files.getFileStore(path);
            return new long[]{store.getUsableSpace(), store.getTotalSpace()};
        } catch (Exception e) {
            return null;
        }
    }
}
