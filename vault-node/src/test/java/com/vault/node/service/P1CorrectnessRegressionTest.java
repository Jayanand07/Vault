package com.vault.node.service;

import com.vault.common.model.NodeStatus;
import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.node.election.ElectionService;
import com.vault.node.election.NodeState;
import com.vault.node.metrics.VaultMetrics;
import com.vault.node.model.IdempotencyKey;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.placement.ConsistentHashRing;
import com.vault.node.repository.ElectionRepository;
import com.vault.node.repository.IdempotencyKeyRepository;
import com.vault.node.repository.MultipartUploadRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.MetadataIntegrityService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * Focused regression tests for Batch 2 (P1) correctness fixes:
 * lease expiry & step-down guard in NodeState/ElectionService, sorted ring diff,
 * UploadSpooler data-dir/tmp placement, writeTombstoneMarker error propagation,
 * ReadRepairService multi-source fallback, and GC reaping of PENDING versions & expired idempotency keys.
 */
class P1CorrectnessRegressionTest {

    @Test
    void nodeStateChecksLeaseExpiryAndRejectsSteppedDownSameTermHeartbeat() {
        UUID selfId = UUID.randomUUID();
        NodeRegistryService registry = mock(NodeRegistryService.class);
        NodeRepository nodeRepo = mock(NodeRepository.class);
        ElectionRepository electionRepo = mock(ElectionRepository.class);
        VaultMetrics metrics = mock(VaultMetrics.class);
        when(registry.getSelfNodeId()).thenReturn(selfId);

        NodeState state = new NodeState(registry, nodeRepo);
        state.setLeaderId(selfId, 5L, 1L);
        long waitUntil = System.nanoTime() + 10_000_000L;
        while (System.nanoTime() < waitUntil) {
            Thread.onSpinWait();
        }
        assertFalse(state.isLeader(), "isLeader() must return false once local leaseExpiresNanos passes");

        state.setLeaderId(selfId, 6L, 10_000L);
        assertTrue(state.isLeader());

        state.markSteppedDown(selfId, 6L);
        state.setLeaderId(null, 6L);
        assertFalse(state.isLeader());

        ElectionService electionService = new ElectionService(electionRepo, registry, state, metrics);
        electionService.recordHeartbeat(6L, selfId);
        assertFalse(state.isLeader(), "Delayed heartbeat for stepped-down (term, leaderId) must be ignored");

        // Higher term supersedes step-down cleanly
        electionService.recordHeartbeat(7L, selfId);
        assertTrue(state.isLeader());
    }

    @Test
    void nodeRegistryDoesNotRebuildRingWhenOnlyTimestampsOrRowOrderChange() {
        NodeRepository repo = mock(NodeRepository.class);
        ConsistentHashRing ring = mock(ConsistentHashRing.class);
        NodeRegistryService registry = new NodeRegistryService(repo, ring);

        UUID idA = UUID.fromString("00000000-0000-0000-0000-000000000001");
        UUID idB = UUID.fromString("00000000-0000-0000-0000-000000000002");

        Node a1 = node(idA, "127.0.0.1:8081", NodeStatus.UP, OffsetDateTime.now().minusSeconds(10));
        Node b1 = node(idB, "127.0.0.1:8082", NodeStatus.UP, OffsetDateTime.now().minusSeconds(10));
        Node a2 = node(idA, "127.0.0.1:8081", NodeStatus.UP, OffsetDateTime.now());
        Node b2 = node(idB, "127.0.0.1:8082", NodeStatus.UP, OffsetDateTime.now());

        when(repo.findAll()).thenReturn(List.of(a1, b1)).thenReturn(List.of(b2, a2));

        registry.refreshRing();
        registry.refreshRing();
        verify(ring, times(1)).rebuild(anyList());
    }

    @Test
    void uploadSpoolerPlacesTempFilesInsideConfiguredDataDirTmp(@TempDir Path dir) throws Exception {
        UploadSpooler spooler = new UploadSpooler(1024 * 1024, 65536, 0L, 0L, dir.toString());
        Path tmp = spooler.createTempFile("vault-p1-", ".tmp");
        try {
            assertEquals(dir.resolve("tmp").toAbsolutePath().normalize(), tmp.getParent().toAbsolutePath().normalize());
            assertTrue(Files.exists(tmp));
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    @Test
    void writeTombstoneMarkerPropagatesIoErrorInsteadOfSwallowing(@TempDir Path dir) throws Exception {
        LocalStorageService storage = new LocalStorageService();
        ReflectionTestUtils.setField(storage, "dataDirStr", dir.toString());
        storage.init();

        // Replace tombstones directory with a regular file to force IOException deterministically
        Path tombstonesPath = dir.resolve("tombstones");
        Files.delete(tombstonesPath);
        Files.writeString(tombstonesPath, "not-a-directory");

        assertThrows(UncheckedIOException.class, () -> storage.writeTombstoneMarker("obj/a.txt", 1L));
    }

    @Test
    void readRepairFallsThroughToSecondHealthySourceWhenFirstFails(@TempDir Path dir) throws Exception {
        UUID selfId = UUID.randomUUID();
        UUID badHealthyId = UUID.randomUUID();
        UUID goodHealthyId = UUID.randomUUID();
        String expected = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        ReplicaRepository repRepo = mock(ReplicaRepository.class);
        NodeRepository nodeRepo = mock(NodeRepository.class);
        LocalStorageService storage = mock(LocalStorageService.class);
        NodeRegistryService registry = mock(NodeRegistryService.class);
        PeerObjectClient peerClient = mock(PeerObjectClient.class);
        NodeState state = mock(NodeState.class);
        VaultMetrics metrics = mock(VaultMetrics.class);

        when(registry.getSelfNodeId()).thenReturn(selfId);

        Replica r1 = new Replica();
        r1.setObjectId("obj/fb.bin");
        r1.setVersion(1L);
        r1.setNodeId(badHealthyId);
        r1.setChecksumSha256(expected);
        r1.setStatus(ReplicaStatus.HEALTHY);

        Replica r2 = new Replica();
        r2.setObjectId("obj/fb.bin");
        r2.setVersion(1L);
        r2.setNodeId(goodHealthyId);
        r2.setChecksumSha256(expected);
        r2.setStatus(ReplicaStatus.HEALTHY);

        Node n1 = node(badHealthyId, "127.0.0.1:9001", NodeStatus.UP, OffsetDateTime.now());
        Node n2 = node(goodHealthyId, "127.0.0.1:9002", NodeStatus.UP, OffsetDateTime.now());

        when(repRepo.findByObjectIdAndVersion("obj/fb.bin", 1L)).thenReturn(List.of(r1, r2));
        when(nodeRepo.findById(badHealthyId)).thenReturn(Optional.of(n1));
        when(nodeRepo.findById(goodHealthyId)).thenReturn(Optional.of(n2));

        Path staged = dir.resolve("verified.tmp");
        Files.writeString(staged, "ok");

        when(peerClient.fetchVerifiedToTempFile(n1, "obj/fb.bin", 1L, expected, -1L))
                .thenReturn(new PeerObjectClient.FetchResult(PeerObjectClient.FetchStatus.CORRUPT, null, -1L));
        when(peerClient.fetchVerifiedToTempFile(n2, "obj/fb.bin", 1L, expected, -1L))
                .thenReturn(new PeerObjectClient.FetchResult(PeerObjectClient.FetchStatus.VERIFIED, staged, 2L));

        ReadRepairService repair = new ReadRepairService(
                repRepo, nodeRepo, storage, registry, WebClient.builder().build(), peerClient, state, metrics);

        repair.repair("obj/fb.bin", 1L, selfId);

        verify(storage).replaceCorrupt(eq("obj/fb.bin"), eq(1L), eq(expected), any());
        verify(peerClient).fetchVerifiedToTempFile(n1, "obj/fb.bin", 1L, expected, -1L);
        verify(peerClient).fetchVerifiedToTempFile(n2, "obj/fb.bin", 1L, expected, -1L);
    }

    @Test
    void gcReapsExpiredPendingVersionsSkippingActiveMultipartAndDeletesExpiredIdempotencyKeys(@TempDir Path dir) {
        ObjectMetaRepository metaRepo = mock(ObjectMetaRepository.class);
        ReplicaRepository repRepo = mock(ReplicaRepository.class);
        NodeRepository nodeRepo = mock(NodeRepository.class);
        NodeRegistryService registry = mock(NodeRegistryService.class);
        LocalStorageService storage = mock(LocalStorageService.class);
        NodeState state = mock(NodeState.class);
        MetadataIntegrityService hmac = mock(MetadataIntegrityService.class);
        MultipartUploadRepository mpRepo = mock(MultipartUploadRepository.class);
        IdempotencyKeyRepository idemRepo = mock(IdempotencyKeyRepository.class);
        CredentialQuotaService quotaSvc = mock(CredentialQuotaService.class);

        when(state.isLeader()).thenReturn(true);
        when(metaRepo.findGcCandidates(any(), any(), any(), any())).thenReturn(List.of());
        when(metaRepo.findSupersededActiveVersions(any(), any(), any())).thenReturn(List.of());

        ObjectMeta orphanPending = new ObjectMeta();
        orphanPending.setObjectId("orphan/pending.bin");
        orphanPending.setVersion(1L);
        orphanPending.setStatus(ObjectStatus.PENDING);
        orphanPending.setOwnerCredentialId("s3:AKIA_TEST");
        orphanPending.setQuotaReservedBytes(4096L);

        ObjectMeta activeMpPending = new ObjectMeta();
        activeMpPending.setObjectId("mp/active.bin");
        activeMpPending.setVersion(1L);
        activeMpPending.setStatus(ObjectStatus.PENDING);

        when(metaRepo.findExpiredPendingVersions(eq(ObjectStatus.PENDING), any()))
                .thenReturn(List.of(orphanPending, activeMpPending));
        when(mpRepo.existsByObjectIdAndVersionAndStatus("orphan/pending.bin", 1L, "IN_PROGRESS")).thenReturn(false);
        when(mpRepo.existsByObjectIdAndVersionAndStatus("mp/active.bin", 1L, "IN_PROGRESS")).thenReturn(true);
        when(repRepo.findByObjectIdAndVersion("orphan/pending.bin", 1L)).thenReturn(List.of());
        when(idemRepo.deleteExpired(any())).thenReturn(3);

        GarbageCollector gc = new GarbageCollector(
                metaRepo, repRepo, nodeRepo, registry, WebClient.builder().build(), storage, state, hmac);
        ReflectionTestUtils.setField(gc, "dataDirStr", dir.toString());
        ReflectionTestUtils.setField(gc, "multipartUploadRepository", mpRepo);
        ReflectionTestUtils.setField(gc, "idempotencyKeyRepository", idemRepo);
        gc.setCredentialQuotaService(quotaSvc);

        gc.sweep();

        verify(metaRepo).delete(orphanPending);
        verify(quotaSvc).releaseReservation("s3:AKIA_TEST", 4096L);
        verify(metaRepo, never()).delete(activeMpPending);
        verify(idemRepo).deleteExpired(any());
    }

    private static Node node(UUID id, String addr, NodeStatus status, OffsetDateTime lastHeartbeat) {
        Node n = new Node();
        n.setNodeId(id);
        n.setAddress(addr);
        n.setStatus(status);
        n.setLastHeartbeat(lastHeartbeat);
        return n;
    }
}
