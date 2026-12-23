package com.vault.node.service;

import com.vault.common.model.DurabilityTier;
import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.controller.InternalController;
import com.vault.node.election.ElectionService;
import com.vault.node.election.NodeState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectChunkReplicaId;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.model.ReplicaId;
import com.vault.node.placement.ConsistentHashRing;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.ObjectIdValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class VerifyDigestSeekAndKeysetTest {

    @TempDir
    Path tempDir;

    @Test
    void seekableChannelInputStreamAndChunkedRangeSeekReadExactTailBytes() throws Exception {
        LocalStorageService storage = initStorage(tempDir);
        byte[] payload = new byte[2 * 1024 * 1024];
        for (int i = 0; i < payload.length; i++) {
            payload[i] = (byte) (i * 31 + 7);
        }
        String sha = ChecksumUtil.sha256(payload);
        storage.store("seek/large.bin", 1L, new ByteArrayInputStream(payload));

        try (InputStream stream = storage.openVerifiedStream("seek/large.bin", 1L, sha, payload.length)) {
            assertInstanceOf(SeekableChannelInputStream.class, stream);
            long skip = payload.length - 128L;
            stream.skipNBytes(skip);
            byte[] tail = stream.readAllBytes();
            assertArrayEquals(Arrays.copyOfRange(payload, payload.length - 128, payload.length), tail);
        }

        byte[] c0 = "0123456789".getBytes(StandardCharsets.UTF_8);
        byte[] c1 = "ABCDEFGHIJ".getBytes(StandardCharsets.UTF_8);
        String h0 = ChecksumUtil.sha256(c0);
        String h1 = ChecksumUtil.sha256(c1);
        storage.storeChunk("seek/chunked.bin", 1L, 0, new ByteArrayInputStream(c0));
        storage.storeChunk("seek/chunked.bin", 1L, 1, new ByteArrayInputStream(c1));

        ObjectChunk chunk0 = new ObjectChunk();
        chunk0.setChunkIndex(0);
        chunk0.setSizeBytes((long) c0.length);
        chunk0.setSha256(h0);
        ObjectChunk chunk1 = new ObjectChunk();
        chunk1.setChunkIndex(1);
        chunk1.setSizeBytes((long) c1.length);
        chunk1.setSha256(h1);

        List<ChunkedObjectInputStream.ChunkSlice> slices = List.of(
                new ChunkedObjectInputStream.ChunkSlice(chunk0, 7, 3),
                new ChunkedObjectInputStream.ChunkSlice(chunk1, 0, 4));
        ChunkedObjectInputStream.ChunkStreamOpener opener = c ->
                storage.openVerifiedChunkStream("seek/chunked.bin", 1L, c.getChunkIndex(), c.getSha256(), c.getSizeBytes());

        try (ChunkedObjectInputStream cis = new ChunkedObjectInputStream(slices, opener, opener.openVerifiedChunk(chunk0))) {
            assertEquals("789ABCD", new String(cis.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @Test
    void verifyDigestEndpointReportsVerifiedCorruptMissingAndUnauthorized() throws Exception {
        String secret = TestEphemeralCredentials.nodeCredential();
        UUID selfId = UUID.randomUUID();
        LocalStorageService storage = initStorage(tempDir);
        ReplicaRepository replicaRepo = mock(ReplicaRepository.class);
        ObjectMetaRepository metaRepo = mock(ObjectMetaRepository.class);
        NodeRegistryService registry = mock(NodeRegistryService.class);
        ElectionService election = mock(ElectionService.class);
        NodeState nodeState = new NodeState(registry, mock(NodeRepository.class));
        ObjectChunkRepository chunkRepo = mock(ObjectChunkRepository.class);
        ObjectChunkReplicaRepository chunkReplicaRepo = mock(ObjectChunkReplicaRepository.class);

        when(registry.getSelfNodeId()).thenReturn(selfId);

        InternalController controller = new InternalController(
                storage, replicaRepo, metaRepo, registry, election, nodeState,
                new ObjectIdValidator(), chunkRepo, chunkReplicaRepo);
        ReflectionTestUtils.setField(controller, "nodeSecret", secret);

        byte[] data = "digest-check-payload".getBytes(StandardCharsets.UTF_8);
        String sha = ChecksumUtil.sha256(data);
        storage.store("obj/a.txt", 1L, new ByteArrayInputStream(data));

        Replica replica = new Replica();
        replica.setObjectId("obj/a.txt");
        replica.setVersion(1L);
        replica.setNodeId(selfId);
        replica.setChecksumSha256(sha);
        replica.setStatus(ReplicaStatus.HEALTHY);
        when(replicaRepo.findById(new ReplicaId("obj/a.txt", 1L, selfId))).thenReturn(Optional.of(replica));

        // 1. Wrong secret -> 401
        assertEquals(HttpStatus.UNAUTHORIZED,
                controller.verifyDigest("obj/a.txt", 1L, null, sha, data.length, "wrong").getStatusCode());

        // 2. Valid local replica -> VERIFIED
        ResponseEntity<Map<String, Object>> ok =
                controller.verifyDigest("obj/a.txt", 1L, null, sha, data.length, secret);
        assertEquals(HttpStatus.OK, ok.getStatusCode());
        assertEquals("VERIFIED", ok.getBody().get("status"));
        assertEquals(sha, ok.getBody().get("actualChecksum"));
        assertEquals((long) data.length, ok.getBody().get("actualSizeBytes"));

        // 3. Mismatched expected size -> CORRUPT
        assertEquals("CORRUPT",
                controller.verifyDigest("obj/a.txt", 1L, null, sha, data.length + 5L, secret).getBody().get("status"));

        // 4. Missing replica -> 200 MISSING (never confuses with rolling-upgrade HTTP 404)
        assertEquals("MISSING",
                controller.verifyDigest("obj/missing.txt", 1L, null, null, -1L, secret).getBody().get("status"));

        // 5. Bit-flipped chunk -> CORRUPT
        byte[] chunkData = "chunk-bytes".getBytes(StandardCharsets.UTF_8);
        String cSha = ChecksumUtil.sha256(chunkData);
        storage.storeChunk("obj/chunk.bin", 2L, 0, new ByteArrayInputStream(chunkData));
        Path chunkPath = storage.getChunkFilePath("obj/chunk.bin", 2L, 0);
        Files.write(chunkPath, new byte[]{'Z'}, StandardOpenOption.WRITE);

        ObjectChunkReplica cr = new ObjectChunkReplica();
        cr.setObjectId("obj/chunk.bin");
        cr.setVersion(2L);
        cr.setChunkIndex(0);
        cr.setNodeId(selfId);
        cr.setChecksumSha256(cSha);
        cr.setStatus(ReplicaStatus.HEALTHY);
        when(chunkReplicaRepo.findById(new ObjectChunkReplicaId("obj/chunk.bin", 2L, 0, selfId)))
                .thenReturn(Optional.of(cr));
        assertEquals("CORRUPT",
                controller.verifyDigest("obj/chunk.bin", 2L, 0, cSha, chunkData.length, secret).getBody().get("status"));
    }

    @Test
    void peerObjectClientUsesVerifyDigestAndFallsBackOn404ForRollingUpgrades() {
        String secret = TestEphemeralCredentials.nodeCredential();
        List<String> requestedPaths = new ArrayList<>();
        AtomicReference<HttpStatus> digestStatus = new AtomicReference<>(HttpStatus.OK);
        byte[] payload = "fallback-body".getBytes(StandardCharsets.UTF_8);
        String sha = ChecksumUtil.sha256(payload);

        WebClient webClient = WebClient.builder()
                .exchangeFunction(req -> {
                    requestedPaths.add(req.url().getPath());
                    if (req.url().getPath().equals("/internal/verify-digest")) {
                        HttpStatus st = digestStatus.get();
                        if (st == HttpStatus.OK) {
                            return Mono.just(ClientResponse.create(HttpStatus.OK)
                                    .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                                    .body("{\"status\":\"VERIFIED\",\"actualChecksum\":\"" + sha + "\",\"actualSizeBytes\":" + payload.length + "}")
                                    .build());
                        }
                        return Mono.just(ClientResponse.create(st).build());
                    }
                    return Mono.just(ClientResponse.create(HttpStatus.OK)
                            .header("Content-Type", MediaType.APPLICATION_OCTET_STREAM_VALUE)
                            .body(new String(payload, StandardCharsets.UTF_8))
                            .build());
                })
                .build();

        PeerObjectClient client = new PeerObjectClient(webClient, secret, 1024 * 1024, tempDir.toString());
        Node peer = new Node();
        peer.setAddress("127.0.0.1:8081");

        assertEquals(PeerObjectClient.FetchStatus.VERIFIED,
                client.verifyRemoteChecksum(peer, "doc/1.txt", 1L, sha, payload.length));
        assertEquals(List.of("/internal/verify-digest"), requestedPaths);

        // Simulate older peer returning 404 on /internal/verify-digest -> falls back to /internal/objects
        requestedPaths.clear();
        digestStatus.set(HttpStatus.NOT_FOUND);
        assertEquals(PeerObjectClient.FetchStatus.VERIFIED,
                client.verifyRemoteChunkChecksum(peer, "doc/1.txt", 1L, 0, sha, payload.length));
        assertEquals(List.of("/internal/verify-digest", "/internal/objects"), requestedPaths);
    }

    @Test
    void rebalanceServicePagesByCursorAndWrapsWithoutCallingFindAllActive() {
        MetadataService metadataService = mock(MetadataService.class);
        NodeRegistryService nodeRegistry = mock(NodeRegistryService.class);
        ConsistentHashRing ring = mock(ConsistentHashRing.class);
        ReplicaRepository replicaRepo = mock(ReplicaRepository.class);
        ReadRepairService repair = mock(ReadRepairService.class);
        GarbageCollector gc = mock(GarbageCollector.class);
        UUID selfId = UUID.randomUUID();
        when(nodeRegistry.getSelfNodeId()).thenReturn(selfId);
        NodeState nodeState = new NodeState(nodeRegistry, mock(NodeRepository.class));
        nodeState.setLeaderId(selfId, 1L);

        Node n1 = new Node();
        n1.setNodeId(selfId);
        n1.setAddress("node-1:8080");
        when(nodeRegistry.getActiveNodes()).thenReturn(List.of(n1));
        when(ring.getTargetNodes(anyString(), anyInt(), any())).thenReturn(List.of(n1));

        ObjectMeta objA = activeMeta("a/1.bin");
        ObjectMeta objB = activeMeta("b/2.bin");
        ObjectMeta objC = activeMeta("c/3.bin");

        when(metadataService.findActiveBatchAfterCursor("", 2)).thenReturn(List.of(objA, objB));
        when(metadataService.findActiveBatchAfterCursor("b/2.bin", 2)).thenReturn(List.of(objC));
        when(replicaRepo.findByObjectIdAndVersion(anyString(), eq(1L))).thenReturn(List.of());

        RebalanceService service = new RebalanceService(
                metadataService, nodeRegistry, ring, replicaRepo, repair, gc, nodeState);
        ReflectionTestUtils.setField(service, "rateLimitObjectsPerSec", 10);
        ReflectionTestUtils.setField(service, "configuredBatchSize", 2);

        service.reconcile();
        assertEquals("b/2.bin", service.getLastCursor());

        service.reconcile();
        assertEquals("", service.getLastCursor(), "Short final page must wrap cursor back to start");

        verify(metadataService, never()).findAllActive();
        verify(metadataService).findActiveBatchAfterCursor("", 2);
        verify(metadataService).findActiveBatchAfterCursor("b/2.bin", 2);
    }

    private static LocalStorageService initStorage(Path dir) throws Exception {
        LocalStorageService s = new LocalStorageService();
        ReflectionTestUtils.setField(s, "dataDirStr", dir.toString());
        s.init();
        return s;
    }

    private static ObjectMeta activeMeta(String key) {
        ObjectMeta m = new ObjectMeta();
        m.setObjectId(key);
        m.setVersion(1L);
        m.setDurabilityTier(DurabilityTier.TEMPORARY);
        m.setStatus(ObjectStatus.ACTIVE);
        return m;
    }
}
