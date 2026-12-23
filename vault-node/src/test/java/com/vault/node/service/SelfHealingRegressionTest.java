package com.vault.node.service;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.ConsistencyMode;
import com.vault.common.model.DurabilityTier;
import com.vault.common.model.NodeStatus;
import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.node.TestEphemeralCredentials;
import com.vault.node.config.WebClientConfig;
import com.vault.node.controller.InternalController;
import com.vault.node.controller.ObjectController;
import com.vault.node.election.ElectionService;
import com.vault.node.election.NodeState;
import com.vault.node.metrics.VaultMetrics;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.ObjectMetaId;
import com.vault.node.model.Replica;
import com.vault.node.model.ReplicaId;
import com.vault.node.placement.ConsistentHashRing;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.security.ObjectIdValidator;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * End-to-end self-healing tests for:
 * (a) Flipping a bit in a local .dat file -> client GET triggers transparent read repair,
 *     restores local .dat to expected SHA-256, and moves corrupt bytes to quarantine/.
 * (b) RebalanceService copies an ACTIVE object version to a newly joined node via /internal/repair-push.
 */
class SelfHealingRegressionTest {

    private static final String NODE_SECRET = TestEphemeralCredentials.nodeCredential();
    private static final UUID NODE_A_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID NODE_B_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");

    @TempDir
    Path tempDir;

    private LocalStorageService storageA;
    private LocalStorageService storageB;
    private MetadataService metadataService;
    private ObjectMetaRepository objectMetaRepository;
    private ReplicaRepository replicaRepository;
    private NodeRepository nodeRepository;
    private NodeRegistryService nodeRegistryService;
    private NodeState nodeState;
    private ConsistentHashRing ring;
    private ReadRepairService readRepairService;
    private ObjectController objectControllerA;
    private InternalController internalControllerB;
    private RebalanceService rebalanceService;
    private HttpServer peerServer;

    @BeforeEach
    void setUp() throws Exception {
        storageA = new LocalStorageService();
        ReflectionTestUtils.setField(storageA, "dataDirStr", tempDir.resolve("nodeA").toString());
        storageA.init();

        storageB = new LocalStorageService();
        ReflectionTestUtils.setField(storageB, "dataDirStr", tempDir.resolve("nodeB").toString());
        storageB.init();

        metadataService = mock(MetadataService.class);
        objectMetaRepository = mock(ObjectMetaRepository.class);
        replicaRepository = mock(ReplicaRepository.class);
        nodeRepository = mock(NodeRepository.class);
        nodeRegistryService = mock(NodeRegistryService.class);
        nodeState = mock(NodeState.class);
        ring = new ConsistentHashRing(10);

        when(nodeRegistryService.getSelfNodeId()).thenReturn(NODE_A_ID);
        when(nodeState.getCurrentTerm()).thenReturn(3L);
        when(nodeState.isLeader()).thenReturn(true);

        var webClient = new WebClientConfig().internalWebClient();
        var validator = new ObjectIdValidator();
        var peerObjectClient = new PeerObjectClient(webClient, NODE_SECRET, 134217728L);
        var vaultMetrics = mock(VaultMetrics.class);
        var adaptiveConsistencyEngine = mock(AdaptiveConsistencyEngine.class);
        when(adaptiveConsistencyEngine.determineConsistency(any())).thenReturn(ConsistencyMode.EVENTUAL);

        readRepairService = new ReadRepairService(
                replicaRepository, nodeRepository, storageA,
                nodeRegistryService, webClient, peerObjectClient, nodeState, vaultMetrics
        );
        ReflectionTestUtils.setField(readRepairService, "nodeSecret", NODE_SECRET);

        objectControllerA = new ObjectController(
                storageA, metadataService, validator, mock(IdempotencyService.class),
                mock(ObjectService.class), new UploadSpooler(134217728L), peerObjectClient,
                nodeState, ring, webClient, readRepairService, nodeRegistryService,
                adaptiveConsistencyEngine, mock(CorruptionGenealogyTracker.class),
                vaultMetrics, replicaRepository
        );
        ReflectionTestUtils.setField(objectControllerA, "nodeSecret", NODE_SECRET);

        NodeRegistryService registryB = mock(NodeRegistryService.class);
        when(registryB.getSelfNodeId()).thenReturn(NODE_B_ID);
        internalControllerB = new InternalController(
                storageB, replicaRepository, objectMetaRepository, registryB,
                mock(ElectionService.class), nodeState, validator
        );
        ReflectionTestUtils.setField(internalControllerB, "nodeSecret", NODE_SECRET);

        rebalanceService = new RebalanceService(
                metadataService, nodeRegistryService, ring, replicaRepository,
                readRepairService, mock(GarbageCollector.class), nodeState
        );
    }

    @AfterEach
    void tearDown() {
        if (peerServer != null) {
            peerServer.stop(0);
        }
    }

    @Test
    void bitFlipInLocalDatFileTriggersTransparentRepairAndQuarantinesCorruptCopy() throws Exception {
        byte[] healthyBytes = "self-healing-bitflip-payload-1234567890".getBytes(StandardCharsets.UTF_8);
        String checksum = ChecksumUtil.sha256(healthyBytes);

        storageA.store("bitflip/doc.bin", 1L, new ByteArrayInputStream(healthyBytes));
        Path localPath = storageA.getFilePath("bitflip/doc.bin", 1L);

        // Flip a bit directly inside the local .dat file
        byte[] corruptedBytes = Files.readAllBytes(localPath);
        corruptedBytes[5] ^= 0x01;
        Files.write(localPath, corruptedBytes);

        peerServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        peerServer.createContext("/internal/objects", exchange -> {
            exchange.sendResponseHeaders(200, healthyBytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(healthyBytes);
            }
        });
        peerServer.start();
        String peerAddr = "127.0.0.1:" + peerServer.getAddress().getPort();

        Node peerNode = node(NODE_B_ID, peerAddr);
        Replica healthyPeerReplica = replica("bitflip/doc.bin", 1L, NODE_B_ID, checksum, ReplicaStatus.HEALTHY);
        Replica brokenLocalReplica = replica("bitflip/doc.bin", 1L, NODE_A_ID, checksum, ReplicaStatus.CORRUPT);

        ObjectMeta meta = activeMeta("bitflip/doc.bin", 1L, healthyBytes.length, checksum, DurabilityTier.STANDARD);
        when(metadataService.findLatestActive("bitflip/doc.bin")).thenReturn(meta);
        when(replicaRepository.findByObjectIdAndVersion("bitflip/doc.bin", 1L))
                .thenReturn(List.of(brokenLocalReplica, healthyPeerReplica));
        when(replicaRepository.findById(new ReplicaId("bitflip/doc.bin", 1L, NODE_A_ID)))
                .thenReturn(Optional.of(brokenLocalReplica));
        when(nodeRegistryService.findNode(NODE_B_ID)).thenReturn(Optional.of(peerNode));
        when(nodeRepository.findById(NODE_B_ID)).thenReturn(Optional.of(peerNode));

        MockHttpServletResponse servletResponse = new MockHttpServletResponse();
        ResponseEntity<?> response = objectControllerA.getObject("bitflip/doc.bin", servletResponse);

        assertEquals(200, response.getStatusCode().value());
        assertArrayEquals(healthyBytes, readBody(response.getBody()),
                "GET must transparently fall back to healthy peer and serve valid bytes");

        assertArrayEquals(healthyBytes, Files.readAllBytes(localPath),
                "Local .dat file must be transparently repaired to match expected checksum");
        assertEquals(checksum, ChecksumUtil.sha256File(localPath));
        assertEquals(ReplicaStatus.HEALTHY, brokenLocalReplica.getStatus());

        try (var quarantined = Files.list(storageA.getQuarantineDir())) {
            List<Path> qFiles = quarantined.toList();
            assertEquals(1, qFiles.size(), "Corrupt .dat copy must be preserved in quarantine/");
            assertArrayEquals(corruptedBytes, Files.readAllBytes(qFiles.get(0)),
                    "Quarantined file must contain exact bit-flipped payload");
        }
    }

    @Test
    void rebalanceCopiesActiveObjectToNewNodeViaRepairPush() throws Exception {
        byte[] payload = "active-rebalance-payload-abcdef".getBytes(StandardCharsets.UTF_8);
        String checksum = ChecksumUtil.sha256(payload);

        storageA.store("rebalance/active.bin", 1L, new ByteArrayInputStream(payload));
        ObjectMeta activeMeta = activeMeta("rebalance/active.bin", 1L, payload.length, checksum, DurabilityTier.STANDARD);
        when(objectMetaRepository.findById(new ObjectMetaId("rebalance/active.bin", 1L)))
                .thenReturn(Optional.of(activeMeta));

        AtomicReference<String> pushedPath = new AtomicReference<>();
        peerServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        peerServer.createContext("/internal/objects", exchange -> {
            exchange.sendResponseHeaders(200, payload.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(payload);
            }
        });
        peerServer.createContext("/internal/repair-push", exchange -> {
            pushedPath.set(exchange.getRequestURI().getPath());
            byte[] bodyBytes = exchange.getRequestBody().readAllBytes();
            HttpServletRequest mockReq = mockServletRequest(bodyBytes);
            ResponseEntity<?> pushResult = internalControllerB.repairPush(
                    exchange.getRequestHeaders().getFirst("X-Vault-Node-Secret"),
                    exchange.getRequestHeaders().getFirst("X-Vault-Checksum"),
                    Long.parseLong(exchange.getRequestHeaders().getFirst("X-Vault-Version")),
                    Long.parseLong(exchange.getRequestHeaders().getFirst("X-Vault-Term")),
                    exchange.getRequestHeaders().getFirst("X-Vault-Object-Id"),
                    mockReq
            );
            byte[] respBody = pushResult.getBody() == null
                    ? new byte[0]
                    : pushResult.getBody().toString().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(pushResult.getStatusCode().value(), respBody.length == 0 ? -1 : respBody.length);
            if (respBody.length > 0) {
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(respBody);
                }
            }
        });
        peerServer.start();
        String addr = "127.0.0.1:" + peerServer.getAddress().getPort();

        Node nodeA = node(NODE_A_ID, addr);
        Node nodeB = node(NODE_B_ID, addr);
        ring.rebuild(List.of(nodeA, nodeB));

        Replica replicaA = replica("rebalance/active.bin", 1L, NODE_A_ID, checksum, ReplicaStatus.HEALTHY);
        when(nodeRegistryService.getActiveNodes()).thenReturn(List.of(nodeA, nodeB));
        when(metadataService.findActiveBatchAfterCursor(anyString(), anyInt())).thenReturn(List.of(activeMeta));
        when(replicaRepository.findByObjectIdAndVersion("rebalance/active.bin", 1L))
                .thenReturn(List.of(replicaA));
        when(nodeRepository.findById(NODE_A_ID)).thenReturn(Optional.of(nodeA));
        when(nodeRepository.findById(NODE_B_ID)).thenReturn(Optional.of(nodeB));

        rebalanceService.reconcile();

        assertEquals("/internal/repair-push", pushedPath.get(),
                "Rebalance of ACTIVE version must push to /internal/repair-push instead of /internal/replicate");
        Path nodeBFile = storageB.getFilePath("rebalance/active.bin", 1L);
        assertTrue(Files.exists(nodeBFile), "New node must store the rebalanced ACTIVE object file");
        assertArrayEquals(payload, Files.readAllBytes(nodeBFile));
        assertEquals(checksum, ChecksumUtil.sha256File(nodeBFile));
        verify(replicaRepository, atLeastOnce()).save(argThat(r ->
                NODE_B_ID.equals(r.getNodeId())
                        && "rebalance/active.bin".equals(r.getObjectId())
                        && r.getStatus() == ReplicaStatus.HEALTHY
                        && checksum.equals(r.getChecksumSha256())));
    }

    private static Node node(UUID id, String addr) {
        Node n = new Node();
        n.setNodeId(id);
        n.setAddress(addr);
        n.setStatus(NodeStatus.UP);
        return n;
    }

    private static Replica replica(String objectId, long version, UUID nodeId, String checksum, ReplicaStatus status) {
        Replica r = new Replica();
        r.setObjectId(objectId);
        r.setVersion(version);
        r.setNodeId(nodeId);
        r.setChecksumSha256(checksum);
        r.setStatus(status);
        return r;
    }

    private static ObjectMeta activeMeta(String objectId, long version, long size, String checksum, DurabilityTier tier) {
        ObjectMeta meta = new ObjectMeta();
        meta.setObjectId(objectId);
        meta.setVersion(version);
        meta.setSizeBytes(size);
        meta.setChecksumSha256(checksum);
        meta.setDurabilityTier(tier);
        meta.setTerm(1L);
        meta.setStatus(ObjectStatus.ACTIVE);
        return meta;
    }

    private static HttpServletRequest mockServletRequest(byte[] bodyBytes) throws IOException {
        HttpServletRequest req = mock(HttpServletRequest.class);
        when(req.getContentLengthLong()).thenReturn((long) bodyBytes.length);
        when(req.getInputStream()).thenReturn(new ServletInputStream() {
            private final ByteArrayInputStream bais = new ByteArrayInputStream(bodyBytes);
            @Override public boolean isFinished() { return bais.available() == 0; }
            @Override public boolean isReady() { return true; }
            @Override public void setReadListener(ReadListener readListener) {}
            @Override public int read() { return bais.read(); }
            @Override public int read(byte[] b, int off, int len) { return bais.read(b, off, len); }
        });
        return req;
    }

    private static byte[] readBody(Object body) throws Exception {
        if (body instanceof StreamingResponseBody srb) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            srb.writeTo(out);
            return out.toByteArray();
        }
        if (body instanceof org.springframework.core.io.Resource res) {
            try (InputStream is = res.getInputStream()) {
                return is.readAllBytes();
            }
        }
        if (body instanceof byte[] bytes) {
            return bytes;
        }
        return new byte[0];
    }
}
