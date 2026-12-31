package com.vault.node.metrics;

import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.node.election.NodeState;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Exposes cached cluster-leadership, disk-capacity, and replication-deficit gauges so
 * Prometheus scrapes remain O(1) without querying PostgreSQL or blocking on I/O per scrape.
 */
@Component
@Slf4j
public class VaultHealthMetricsBinder {

    private final NodeState nodeState;
    private final ObjectMetaRepository objectMetaRepository;
    private final ReplicaRepository replicaRepository;
    private final Path dataDir;

    private final AtomicLong diskUsableBytes = new AtomicLong(0L);
    private final AtomicLong diskTotalBytes = new AtomicLong(0L);
    private final AtomicLong underReplicatedObjects = new AtomicLong(0L);

    public VaultHealthMetricsBinder(
            MeterRegistry registry,
            NodeState nodeState,
            ObjectMetaRepository objectMetaRepository,
            ReplicaRepository replicaRepository,
            @Value("${vault.node.data-dir:/tmp/vault-data}") String dataDirStr) {
        this.nodeState = nodeState;
        this.objectMetaRepository = objectMetaRepository;
        this.replicaRepository = replicaRepository;
        this.dataDir = Paths.get(dataDirStr);

        Gauge.builder("vault.cluster.has_leader", nodeState, ns -> ns.getLeaderId() != null ? 1.0 : 0.0)
                .description("1 when this node recognizes an active cluster leader, 0 otherwise")
                .register(registry);
        Gauge.builder("vault.storage.disk.usable_bytes", diskUsableBytes, AtomicLong::get)
                .description("Usable bytes remaining on the node data-dir filesystem")
                .register(registry);
        Gauge.builder("vault.storage.disk.total_bytes", diskTotalBytes, AtomicLong::get)
                .description("Total capacity in bytes of the node data-dir filesystem")
                .register(registry);
        Gauge.builder("vault.storage.under_replicated_objects", underReplicatedObjects, AtomicLong::get)
                .description("Count of latest ACTIVE objects below target N healthy replicas (leader-computed)")
                .register(registry);

        refreshDiskMetrics();
    }

    @Scheduled(fixedDelayString = "${vault.metrics.disk-refresh-ms:15000}")
    public void refreshDiskMetrics() {
        try {
            Path probe = Files.exists(dataDir) ? dataDir : Paths.get(System.getProperty("java.io.tmpdir", "/tmp"));
            FileStore store = Files.getFileStore(probe);
            diskUsableBytes.set(Math.max(0L, store.getUsableSpace()));
            diskTotalBytes.set(Math.max(0L, store.getTotalSpace()));
        } catch (Exception e) {
            log.debug("Failed refreshing disk metrics for {}: {}", dataDir, e.getMessage());
        }
    }

    @Scheduled(fixedDelayString = "${vault.metrics.replication-refresh-ms:30000}", initialDelay = 15000)
    public void refreshReplicationDeficit() {
        if (!nodeState.isLeader()) {
            underReplicatedObjects.set(0L);
            return;
        }
        try {
            List<ObjectMeta> active = objectMetaRepository.findByStatusOnlyLatest(ObjectStatus.ACTIVE);
            long deficient = 0L;
            for (ObjectMeta meta : active) {
                int targetN = meta.getDurabilityTier() != null ? meta.getDurabilityTier().getN() : 3;
                List<Replica> replicas = replicaRepository.findByObjectIdAndVersion(meta.getObjectId(), meta.getVersion());
                long healthy = replicas.stream().filter(r -> r.getStatus() == ReplicaStatus.HEALTHY).count();
                if (healthy < targetN) {
                    deficient++;
                }
            }
            underReplicatedObjects.set(deficient);
        } catch (Exception e) {
            log.debug("Failed refreshing under-replicated object gauge: {}", e.getMessage());
        }
    }
}
