package com.vault.node.metrics;

import com.vault.common.model.DurabilityTier;
import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.node.election.NodeState;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.InternalEndpointFilter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class VaultHealthMetricsTest {

    @TempDir
    Path tempDir;

    @Test
    void registersLeadershipDiskAndUnderReplicationGaugesAndCountsMtlsRejections() throws Exception {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        NodeState nodeState = mock(NodeState.class);
        ObjectMetaRepository objRepo = mock(ObjectMetaRepository.class);
        ReplicaRepository repRepo = mock(ReplicaRepository.class);

        when(nodeState.getLeaderId()).thenReturn(null);
        when(nodeState.isLeader()).thenReturn(false);

        VaultHealthMetricsBinder binder =
                new VaultHealthMetricsBinder(registry, nodeState, objRepo, repRepo, tempDir.toString());
        assertEquals(0.0, registry.get("vault.cluster.has_leader").gauge().value());
        assertTrue(registry.get("vault.storage.disk.total_bytes").gauge().value() > 0.0);
        assertTrue(registry.get("vault.storage.disk.usable_bytes").gauge().value() > 0.0);

        ObjectMeta obj = new ObjectMeta();
        obj.setObjectId("team-a/file.bin");
        obj.setVersion(1L);
        obj.setStatus(ObjectStatus.ACTIVE);
        obj.setDurabilityTier(DurabilityTier.STANDARD);
        Replica r1 = new Replica();
        r1.setStatus(ReplicaStatus.HEALTHY);

        when(nodeState.getLeaderId()).thenReturn(UUID.randomUUID());
        when(nodeState.isLeader()).thenReturn(true);
        when(objRepo.findByStatusOnlyLatest(ObjectStatus.ACTIVE)).thenReturn(List.of(obj));
        when(repRepo.findByObjectIdAndVersion("team-a/file.bin", 1L)).thenReturn(List.of(r1));

        binder.refreshReplicationDeficit();
        assertEquals(1.0, registry.get("vault.cluster.has_leader").gauge().value());
        assertEquals(1.0, registry.get("vault.storage.under_replicated_objects").gauge().value());

        VaultMetrics metrics = new VaultMetrics(registry);
        InternalEndpointFilter filter = new InternalEndpointFilter(8090, true, true, metrics);
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/internal/heartbeat");
        req.setLocalPort(8090);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilter(req, resp, mock(FilterChain.class));
        assertEquals(403, resp.getStatus());
        assertEquals(1.0, registry.get("vault.internal.mtls.handshake.failures.total").counter().count());
    }
}
