package com.vault.node;

import com.sun.net.httpserver.HttpServer;
import com.vault.common.model.DurabilityTier;
import com.vault.common.model.NodeStatus;
import com.vault.common.model.ObjectStatus;
import com.vault.common.model.ReplicaStatus;
import com.vault.common.util.ChecksumUtil;
import com.vault.common.util.ObjectKey;
import com.vault.node.controller.ObjectController;
import com.vault.node.election.HeartbeatService;
import com.vault.node.election.NodeState;
import com.vault.node.model.ElectionState;
import com.vault.node.model.Node;
import com.vault.node.model.ObjectChunk;
import com.vault.node.model.ObjectChunkReplica;
import com.vault.node.model.ObjectMeta;
import com.vault.node.model.Replica;
import com.vault.node.repository.ElectionStateRepository;
import com.vault.node.repository.NodeRepository;
import com.vault.node.repository.ObjectChunkReplicaRepository;
import com.vault.node.repository.ObjectChunkRepository;
import com.vault.node.repository.ObjectMetaRepository;
import com.vault.node.repository.ReplicaRepository;
import com.vault.node.service.BackgroundScrubber;
import com.vault.node.service.GarbageCollector;
import com.vault.node.service.NodeRegistryService;
import com.vault.node.service.RebalanceService;
import com.vault.node.service.S3CredentialService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ContextConfiguration;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Phase 2 regression & crash-window suite covering:
 * - Fixed-chunk streaming writes & verified chunked reads (64 KiB chunks in test config)
 * - Leader lease fencing / failure after chunk k of n (FAILED rollback + GC chunk cleanup)
 * - Follower death mid-chunk (quorum-tolerated commit vs quorum-loss FAILED rollback)
 * - Bit-rot on a single chunk -> transparent peer fallback + quarantine + repair + scrubber
 * - Idempotency key retry after leader death across multi-chunk upload (strictly 1 ACTIVE version)
 * - Cross-chunk Range 206 Partial Content without reading earlier chunks
 * - Rebalance missing chunk recovery
 * - Zero-reassembly S3 multipart across multi-chunk boundaries
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.datasource.url=jdbc:h2:mem:vault_chunking_test;MODE=PostgreSQL;NON_KEYWORDS=KEY;DB_CLOSE_DELAY=-1",
                "spring.datasource.username=sa",
                "spring.datasource.driver-class-name=org.h2.Driver",
                "spring.flyway.enabled=false",
                "spring.jpa.hibernate.ddl-auto=create-drop",
                "spring.task.scheduling.enabled=false",
                "vault.node.id=11111111-1111-1111-1111-111111111111",
                "vault.node.address=127.0.0.1:8081",
                "vault.node.data-dir=${java.io.tmpdir}/vault-chunking-test-data",
                "vault.security.api-keys=chunking-test-key-0123456789abcdef",
                "vault.storage.chunk-size-bytes=65536",
                "vault.storage.max-object-size-bytes=10485760",
                "vault.storage.max-per-key-bytes=524288",
                "vault.storage.min-free-disk-bytes=1024",
                "vault.repair.orphan-grace-seconds=0"
        }
)
@ContextConfiguration(initializers = TestEphemeralCredentials.class)
class ChunkingAndCrashWindowIntegrationTest {

    private static final String API_KEY = "chunking-test-key-0123456789abcdef";
    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private static final DateTimeFormatter AMZ_DATE_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

    @LocalServerPort
    private int port;

    @Value("${vault.node.data-dir}")
    private String dataDir;

    @Autowired private TestRestTemplate restTemplate;
    @Autowired private NodeRepository nodeRepository;
    @Autowired private ElectionStateRepository electionStateRepository;
    @Autowired private NodeState nodeState;
    @Autowired private NodeRegistryService nodeRegistryService;
    @Autowired private ObjectMetaRepository objectMetaRepository;
    @Autowired private ObjectChunkRepository objectChunkRepository;
    @Autowired private ObjectChunkReplicaRepository objectChunkReplicaRepository;
    @Autowired private ReplicaRepository replicaRepository;
    @Autowired private GarbageCollector garbageCollector;
    @Autowired private BackgroundScrubber backgroundScrubber;
    @Autowired private RebalanceService rebalanceService;
    @Autowired private S3CredentialService s3CredentialService;
    @Autowired private com.vault.node.service.LocalStorageService localStorageService;
    @Autowired private com.vault.node.service.UploadSpooler uploadSpooler;
    @Autowired private com.vault.node.controller.InternalController internalController;
    @Autowired private com.vault.node.service.MetadataService metadataService;
    @Autowired private com.vault.node.security.MetadataIntegrityService metadataIntegrityService;
    @Autowired private JdbcTemplate jdbcTemplate;

    @Value("${vault.cluster.node-secret}")
    private String nodeSecret;

    @MockBean private HeartbeatService heartbeatService;

    private PeerServerHandle peer2;
    private PeerServerHandle peer3;

    static final class PeerServerHandle {
        final UUID peerId;
        final HttpServer server;
        final ConcurrentHashMap<String, byte[]> store = new ConcurrentHashMap<>();
        final AtomicInteger replicateCallCount = new AtomicInteger(0);
        volatile boolean failReplicate = false;
        volatile boolean failReplicateWith507 = false;
        volatile Runnable onChunkReplicate;

        PeerServerHandle(UUID peerId, HttpServer server) {
            this.peerId = peerId;
            this.server = server;
        }
    }

    @BeforeEach
    void setupCluster() throws Exception {
        deleteDirQuietly(Path.of(dataDir));
        Files.createDirectories(Path.of(dataDir, "objects"));
        Files.createDirectories(Path.of(dataDir, "tmp"));
        Files.createDirectories(Path.of(dataDir, "quarantine"));
        Files.createDirectories(Path.of(dataDir, "tombstones"));
        jdbcTemplate.execute("DELETE FROM multipart_parts");
        jdbcTemplate.execute("DELETE FROM multipart_uploads");
        jdbcTemplate.execute("DELETE FROM object_chunk_replicas");
        jdbcTemplate.execute("DELETE FROM object_chunks");
        jdbcTemplate.execute("DELETE FROM replicas");
        jdbcTemplate.execute("DELETE FROM objects");
        jdbcTemplate.execute("DELETE FROM idempotency_keys");
        jdbcTemplate.execute("DELETE FROM s3_credentials");
        jdbcTemplate.execute("DELETE FROM s3_buckets");

        UUID node1 = UUID.fromString("11111111-1111-1111-1111-111111111111");
        UUID peer2Id = UUID.fromString("22222222-2222-2222-2222-222222222222");
        UUID peer3Id = UUID.fromString("33333333-3333-3333-3333-333333333333");

        peer2 = startPeerServer(peer2Id);
        peer3 = startPeerServer(peer3Id);

        saveNode(node1, "127.0.0.1:" + port);
        saveNode(peer2Id, "127.0.0.1:" + peer2.server.getAddress().getPort());
        saveNode(peer3Id, "127.0.0.1:" + peer3.server.getAddress().getPort());

        long activeTerm = Math.max(10L, nodeState.getCurrentTerm() + 1L);
        ElectionState es = electionStateRepository.findById(1).orElseGet(ElectionState::new);
        es.setId(1);
        es.setLeaderId(node1);
        es.setCurrentTerm(activeTerm);
        es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        es.setUpdatedAt(OffsetDateTime.now());
        electionStateRepository.saveAndFlush(es);

        nodeState.setLeaderId(node1, activeTerm);
        nodeRegistryService.refreshRing();
    }

    @AfterEach
    void teardownCluster() throws Exception {
        if (peer2 != null) peer2.server.stop(0);
        if (peer3 != null) peer3.server.stop(0);
    }

    @Test
    void multiChunkPutGetRangeAndBitRotSelfHealing() throws Exception {
        byte[] payload = deterministicBytes(300 * 1024); // 5 chunks of 64 KiB + tail (300 KiB)
        String key = "chunked/large-sample.bin";

        HttpHeaders putHdr = new HttpHeaders();
        putHdr.set("X-API-Key", API_KEY);
        putHdr.setContentType(MediaType.APPLICATION_OCTET_STREAM);

        ResponseEntity<Map> putResp = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.PUT, new HttpEntity<>(payload, putHdr), Map.class);
        assertEquals(HttpStatus.CREATED, putResp.getStatusCode(), "Chunked PUT failed: " + putResp.getBody());
        assertEquals(ChecksumUtil.sha256(payload), putResp.getBody().get("checksum"));
        assertEquals(payload.length, ((Number) putResp.getBody().get("size")).intValue());

        ObjectMeta meta = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc(key).orElseThrow();
        assertEquals(ObjectStatus.ACTIVE, meta.getStatus());
        assertEquals(65536L, meta.getChunkSize());
        assertEquals(5, meta.getChunkCount());

        List<ObjectChunk> chunks = objectChunkRepository.findOrderedChunks(key, meta.getVersion());
        assertEquals(5, chunks.size());

        // Full streaming GET matches byte-for-byte
        HttpHeaders getHdr = new HttpHeaders();
        getHdr.set("X-API-Key", API_KEY);
        ResponseEntity<byte[]> getResp = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.GET, new HttpEntity<>(getHdr), byte[].class);
        assertEquals(HttpStatus.OK, getResp.getStatusCode());
        assertArrayEquals(payload, getResp.getBody());

        // Corrupt chunk 2 on local node 1 disk (bit-rot)
        Path chunk2Path = Path.of(dataDir, ObjectKey.relativeChunkPath(key, meta.getVersion(), 2));
        assertTrue(Files.exists(chunk2Path));
        byte[] corrupted = Files.readAllBytes(chunk2Path);
        corrupted[123] ^= 0x5A;
        Files.write(chunk2Path, corrupted);

        // Read transparently falls back to peer for chunk 2 and returns intact payload
        ResponseEntity<byte[]> healedGet = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.GET, new HttpEntity<>(getHdr), byte[].class);
        assertEquals(HttpStatus.OK, healedGet.getStatusCode());
        assertArrayEquals(payload, healedGet.getBody());

        // Confirm ZERO uncleaned chunk spool temp files remain inside java.io.tmpdir once async 3rd-peer cleanup finishes
        Path tmpRoot = Path.of(System.getProperty("java.io.tmpdir"));
        long tmpDeadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < tmpDeadline) {
            try (var check = Files.list(tmpRoot)) {
                if (check.noneMatch(p -> p.getFileName().toString().startsWith("vault-chunk-")
                        || p.getFileName().toString().startsWith("vault-upload-"))) {
                    break;
                }
            }
            Thread.sleep(25);
        }
        try (var leftover = Files.list(tmpRoot)) {
            assertEquals(0L, leftover.filter(p -> p.getFileName().toString().startsWith("vault-chunk-")
                    || p.getFileName().toString().startsWith("vault-upload-")).count(),
                    "Chunk spool files must be deleted cleanly once replication completes");
        }

        // Test legacy single-file write (<= 64 KiB) remains readable alongside chunked objects
        byte[] small = deterministicBytes(12000);
        String smallKey = "legacy/single-file.bin";
        ResponseEntity<Map> smallPut = restTemplate.exchange(
                "/api/v1/objects?key=" + smallKey, HttpMethod.PUT, new HttpEntity<>(small, putHdr), Map.class);
        assertEquals(HttpStatus.CREATED, smallPut.getStatusCode());
        ObjectMeta smallMeta = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc(smallKey).orElseThrow();
        assertNull(smallMeta.getChunkCount());
        assertNull(smallMeta.getChunkSize());
        assertArrayEquals(small, restTemplate.exchange(
                "/api/v1/objects?key=" + smallKey, HttpMethod.GET, new HttpEntity<>(getHdr), byte[].class).getBody());

        // Trigger scrubber -> marks corrupt, quarantines bad chunk, and repairs chunk 2 locally
        backgroundScrubber.scrub();
        long deadline = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < deadline) {
            if (ChecksumUtil.sha256File(chunk2Path).equals(chunks.get(2).getSha256())) {
                break;
            }
            Thread.sleep(50);
        }
        assertEquals(chunks.get(2).getSha256(), ChecksumUtil.sha256File(chunk2Path),
                "Corrupt chunk 2 must be repaired locally to exact SHA-256");
        Path quarantineDir = Path.of(dataDir, "quarantine");
        try (var q = Files.list(quarantineDir)) {
            assertTrue(q.anyMatch(p -> p.getFileName().toString().contains(".c2.")),
                    "Quarantine must contain the corrupted chunk 2 file");
        }
    }

    @Test
    void killLeaderMidChunkMarksFailedAndGcCleansOrphanChunks() throws Exception {
        byte[] payload = deterministicBytes(200 * 1024); // 4 chunks
        String key = "crash/leader-mid-chunk.bin";

        // Fence leader lease in DB after 2 chunk replication calls reach peer2
        long startTerm = nodeState.getCurrentTerm();
        AtomicInteger seen = new AtomicInteger(0);
        peer2.onChunkReplicate = () -> {
            if (seen.incrementAndGet() == 2) {
                ElectionState es = electionStateRepository.findById(1).orElseThrow();
                es.setCurrentTerm(startTerm + 1);
                es.setLeaderId(peer2.peerId);
                es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
                electionStateRepository.saveAndFlush(es);
            }
        };

        HttpHeaders putHdr = new HttpHeaders();
        putHdr.set("X-API-Key", API_KEY);
        putHdr.setContentType(MediaType.APPLICATION_OCTET_STREAM);

        ResponseEntity<Map> resp = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.PUT, new HttpEntity<>(payload, putHdr), Map.class);
        assertEquals(HttpStatus.CONFLICT, resp.getStatusCode(), "Expected stale leader rejection: " + resp.getBody());

        ObjectMeta failed = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc(key).orElseThrow();
        assertEquals(ObjectStatus.FAILED, failed.getStatus());

        // Partial version must NOT be readable
        HttpHeaders getHdr = new HttpHeaders();
        getHdr.set("X-API-Key", API_KEY);
        ResponseEntity<String> getFailed = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.GET, new HttpEntity<>(getHdr), String.class);
        assertEquals(HttpStatus.NOT_FOUND, getFailed.getStatusCode());

        // Restore node1 as leader at new term and verify GC sweeps all FAILED chunks + files
        UUID node1 = nodeRegistryService.getSelfNodeId();
        long newTerm = startTerm + 2;
        ElectionState es = electionStateRepository.findById(1).orElseThrow();
        es.setLeaderId(node1);
        es.setCurrentTerm(newTerm);
        es.setLeaseExpires(OffsetDateTime.now().plusMinutes(5));
        electionStateRepository.saveAndFlush(es);
        nodeState.setLeaderId(node1, newTerm);

        assertFalse(objectChunkRepository.findOrderedChunks(key, failed.getVersion()).isEmpty());
        Path chunk0Path = Path.of(dataDir, ObjectKey.relativeChunkPath(key, failed.getVersion(), 0));
        assertTrue(Files.exists(chunk0Path));

        failed.setCreatedAt(OffsetDateTime.now().minusHours(48));
        failed.normalizeCreatedAt();
        metadataIntegrityService.sign(failed);
        objectMetaRepository.saveAndFlush(failed);
        garbageCollector.sweep();

        assertTrue(objectChunkReplicaRepository.findByObjectIdAndVersion(key, failed.getVersion()).isEmpty());
        assertTrue(objectChunkRepository.findOrderedChunks(key, failed.getVersion()).isEmpty());
        assertTrue(objectMetaRepository.findByObjectId(key).isEmpty());
        assertFalse(Files.exists(chunk0Path), "GC must remove orphan chunk files from FAILED versions");
    }

    @Test
    void followerDeathMidChunkCommitsWithQuorumAndRollsBackOnQuorumLoss() throws Exception {
        byte[] payload = deterministicBytes(200 * 1024); // 4 chunks
        AtomicInteger calls = new AtomicInteger(0);
        // Kill peer3 after chunk 0 -> node1 + peer2 still hold W=2 quorum -> must succeed!
        peer3.onChunkReplicate = () -> {
            if (calls.incrementAndGet() >= 2) {
                peer3.failReplicate = true;
            }
        };

        HttpHeaders putHdr = new HttpHeaders();
        putHdr.set("X-API-Key", API_KEY);
        putHdr.setContentType(MediaType.APPLICATION_OCTET_STREAM);

        String okKey = "crash/follower-1-down.bin";
        ResponseEntity<Map> okResp = restTemplate.exchange(
                "/api/v1/objects?key=" + okKey, HttpMethod.PUT, new HttpEntity<>(payload, putHdr), Map.class);
        assertEquals(HttpStatus.CREATED, okResp.getStatusCode(), "Quorum W=2 should survive 1 dead follower: " + okResp.getBody());

        // Now lose BOTH peer2 & peer3 -> quorum lost mid-chunk -> must roll back to FAILED!
        peer3.onChunkReplicate = null;
        peer3.failReplicate = true;
        AtomicInteger p2Calls = new AtomicInteger(0);
        peer2.onChunkReplicate = () -> {
            if (p2Calls.incrementAndGet() >= 2) {
                peer2.failReplicate = true;
            }
        };

        String failKey = "crash/quorum-lost.bin";
        ResponseEntity<Map> failResp = restTemplate.exchange(
                "/api/v1/objects?key=" + failKey, HttpMethod.PUT, new HttpEntity<>(payload, putHdr), Map.class);
        assertEquals(HttpStatus.INSUFFICIENT_STORAGE, failResp.getStatusCode());
        ObjectMeta meta = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc(failKey).orElseThrow();
        assertEquals(ObjectStatus.FAILED, meta.getStatus());
    }

    @Test
    void idempotencyRetryAfterLeaderDeathReplaysCommittedChunkedWriteWithSingleVersion() throws Exception {
        byte[] payload = deterministicBytes(180 * 1024); // 3 chunks
        String key = "idem/chunked-replay.bin";
        String idemKey = "chunked-idem-leader-crash-1";

        // 1. Initial upload succeeds cleanly under term 10 (creates v1 ACTIVE with 3 chunks)
        HttpHeaders hdr1 = new HttpHeaders();
        hdr1.set("X-API-Key", API_KEY);
        hdr1.set("X-Idempotency-Key", idemKey);
        hdr1.setContentType(MediaType.APPLICATION_OCTET_STREAM);
        ResponseEntity<Map> r1 = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.PUT, new HttpEntity<>(payload, hdr1), Map.class);
        assertEquals(HttpStatus.CREATED, r1.getStatusCode());

        // Simulate leader crash BEFORE completeKey by reverting idempotency row back to prior-term IN_PROGRESS
        String scopedKey = ChecksumUtil.sha256(("anonymous|" + idemKey).getBytes(StandardCharsets.UTF_8));
        // Compute scopedKey regardless of apiKeyId using DB row lookup
        List<String> keys = jdbcTemplate.queryForList("SELECT key FROM idempotency_keys", String.class);
        assertEquals(1, keys.size());
        jdbcTemplate.update(
                "UPDATE idempotency_keys SET status = 'IN_PROGRESS', owner_token = 't9:old-leader', lease_expires_at = ?, response_code = NULL, response_payload = NULL WHERE key = ?",
                Timestamp.from(Instant.now().plusSeconds(60)), keys.get(0));

        // 2. Retry same payload + same X-Idempotency-Key on active term (> prior term 9)
        ResponseEntity<Map> replay = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.PUT, new HttpEntity<>(payload, hdr1), Map.class);
        assertEquals(HttpStatus.CREATED, replay.getStatusCode(), "Retry failed: " + replay.getBody());
        assertEquals("true", replay.getHeaders().getFirst("X-Idempotency-Replayed"));
        assertEquals(ChecksumUtil.sha256(payload), replay.getBody().get("checksum"));
        assertEquals(1, objectMetaRepository.findByObjectId(key).size(),
                "Strictly 1 version must exist in objects after post-commit idempotent retry");
    }

    @Test
    void s3CrossChunkRangeAndMultiChunkMultipartWithoutReassembly() throws Exception {
        var cred = s3CredentialService.createCredential("chunk-s3", List.of("read", "write"));
        String host = "localhost:" + port;
        Instant now = Instant.now();

        // 1. S3 PutObject > chunkSize (3 chunks: 64 KiB + 64 KiB + 32 KiB = 160 KiB) & Cross-Chunk Range
        byte[] data = deterministicBytes(160 * 1024);
        String path = "/s3/chunk-bucket/big.bin";
        HttpHeaders putHdr = sign("PUT", path, "", host, ChecksumUtil.sha256(data),
                cred.accessKeyId(), cred.secretAccessKey(), now, "application/octet-stream");
        ResponseEntity<String> putResp = restTemplate.exchange(
                path, HttpMethod.PUT, new HttpEntity<>(data, putHdr), String.class);
        assertEquals(HttpStatus.OK, putResp.getStatusCode(), putResp.getBody());

        // Range spanning chunk 0 -> chunk 1 -> chunk 2: bytes 65500..131200
        int start = 65500;
        int end = 131200;
        HttpHeaders rangeHdr = sign("GET", path, "", host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), now, null);
        rangeHdr.set("Range", "bytes=" + start + "-" + end);
        ResponseEntity<byte[]> rangeResp = restTemplate.exchange(
                path, HttpMethod.GET, new HttpEntity<>(rangeHdr), byte[].class);
        assertEquals(HttpStatus.PARTIAL_CONTENT, rangeResp.getStatusCode());
        assertEquals("bytes " + start + "-" + end + "/" + data.length,
                rangeResp.getHeaders().getFirst("Content-Range"));
        assertArrayEquals(Arrays.copyOfRange(data, start, end + 1), rangeResp.getBody());

        // 2. Rebalance missing chunk 1 on peer3
        ObjectMeta bigMeta = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc("chunk-bucket/big.bin").orElseThrow();
        peer3.store.remove("chunk-bucket/big.bin:v" + bigMeta.getVersion() + ":c1");
        objectChunkReplicaRepository.deleteById(
                new com.vault.node.model.ObjectChunkReplicaId("chunk-bucket/big.bin", bigMeta.getVersion(), 1, peer3.peerId));
        rebalanceService.reconcile();
        long deadline = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < deadline) {
            if (peer3.store.containsKey("chunk-bucket/big.bin:v" + bigMeta.getVersion() + ":c1")) {
                break;
            }
            Thread.sleep(50);
        }
        assertTrue(peer3.store.containsKey("chunk-bucket/big.bin:v" + bigMeta.getVersion() + ":c1"),
                "Rebalance must restore missing chunk c1 onto target node peer3");

        // 3. S3 Multipart where parts exceed chunkSize (150 KiB -> 3 chunks, 90 KiB -> 2 chunks = 5 chunks)
        String mpPath = "/s3/chunk-bucket/mp-big.bin";
        ResponseEntity<String> initResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + mpPath + "?uploads"),
                HttpMethod.POST,
                new HttpEntity<>(sign("POST", mpPath, "uploads=", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, "application/octet-stream")),
                String.class);
        assertEquals(HttpStatus.OK, initResp.getStatusCode());
        String uploadId = extractTag(initResp.getBody(), "UploadId");

        byte[] part1 = deterministicBytes(150 * 1024);
        byte[] part2 = deterministicBytes(90 * 1024);
        String etag1 = uploadPart(mpPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, 1, uploadId, part1);
        String etag2 = uploadPart(mpPath, host, cred.accessKeyId(), cred.secretAccessKey(), now, 2, uploadId, part2);

        byte[] completeXml = ("<CompleteMultipartUpload>"
                + "<Part><PartNumber>1</PartNumber><ETag>" + etag1 + "</ETag></Part>"
                + "<Part><PartNumber>2</PartNumber><ETag>" + etag2 + "</ETag></Part>"
                + "</CompleteMultipartUpload>").getBytes(StandardCharsets.UTF_8);
        ResponseEntity<String> completeResp = restTemplate.exchange(
                URI.create("http://localhost:" + port + mpPath + "?uploadId=" + uploadId),
                HttpMethod.POST,
                new HttpEntity<>(completeXml, sign("POST", mpPath, "uploadId=" + uploadId, host,
                        ChecksumUtil.sha256(completeXml), cred.accessKeyId(), cred.secretAccessKey(), now, MediaType.APPLICATION_XML_VALUE)),
                String.class);
        assertEquals(HttpStatus.OK, completeResp.getStatusCode(), completeResp.getBody());

        ObjectMeta mpMeta = objectMetaRepository.findFirstByObjectIdOrderByVersionDesc("chunk-bucket/mp-big.bin").orElseThrow();
        assertEquals(ObjectStatus.ACTIVE, mpMeta.getStatus());
        assertEquals(5, mpMeta.getChunkCount());
        assertFalse(Files.exists(Path.of(dataDir, "multipart", uploadId)));

        ResponseEntity<byte[]> mpGet = restTemplate.exchange(
                mpPath, HttpMethod.GET,
                new HttpEntity<>(sign("GET", mpPath, "", host, EMPTY_SHA256,
                        cred.accessKeyId(), cred.secretAccessKey(), now, null)),
                byte[].class);
        assertEquals(HttpStatus.OK, mpGet.getStatusCode());
        ByteArrayOutputStream expectedMp = new ByteArrayOutputStream();
        expectedMp.writeBytes(part1);
        expectedMp.writeBytes(part2);
        assertArrayEquals(expectedMp.toByteArray(), mpGet.getBody());
    }

    @Test
    void legacyPreV14SingleFileObjectReadsAndRepairsAfterMigration() throws Exception {
        byte[] legacyBytes = deterministicBytes(32 * 1024);
        String legacySha = ChecksumUtil.sha256(legacyBytes);
        String key = "legacy/pre-v14-repaired.bin";

        // Seed pre-V14 legacy single-file metadata (chunkSize=null, chunkCount=null) + disk payload
        ObjectMeta legacyMeta = new ObjectMeta();
        legacyMeta.setObjectId(key);
        legacyMeta.setVersion(1L);
        legacyMeta.setSizeBytes((long) legacyBytes.length);
        legacyMeta.setChecksumSha256(legacySha);
        legacyMeta.setDurabilityTier(DurabilityTier.STANDARD);
        legacyMeta.setTerm(1L);
        legacyMeta.setStatus(ObjectStatus.ACTIVE);
        legacyMeta.normalizeCreatedAt();
        metadataIntegrityService.sign(legacyMeta);
        legacyMeta.markNew();
        objectMetaRepository.saveAndFlush(legacyMeta);

        UUID node1 = nodeRegistryService.getSelfNodeId();
        localStorageService.store(key, 1L, new java.io.ByteArrayInputStream(legacyBytes));
        Replica r1 = new Replica();
        r1.setObjectId(key);
        r1.setVersion(1L);
        r1.setNodeId(node1);
        r1.setChecksumSha256(legacySha);
        r1.setStatus(ReplicaStatus.HEALTHY);
        replicaRepository.saveAndFlush(r1);

        peer2.store.put(key + ":v1", legacyBytes);
        Replica r2 = new Replica();
        r2.setObjectId(key);
        r2.setVersion(1L);
        r2.setNodeId(peer2.peerId);
        r2.setChecksumSha256(legacySha);
        r2.setStatus(ReplicaStatus.HEALTHY);
        replicaRepository.saveAndFlush(r2);

        peer3.store.put(key + ":v1", legacyBytes);
        Replica r3 = new Replica();
        r3.setObjectId(key);
        r3.setVersion(1L);
        r3.setNodeId(peer3.peerId);
        r3.setChecksumSha256(legacySha);
        r3.setStatus(ReplicaStatus.HEALTHY);
        replicaRepository.saveAndFlush(r3);

        // Corrupt local legacy .v1.dat
        Path legacyPath = localStorageService.getFilePath(key, 1L);
        byte[] bad = Files.readAllBytes(legacyPath);
        bad[42] ^= 0x3C;
        Files.write(legacyPath, bad);

        // Read transparently falls back to peer2, scrubber repairs & quarantines corrupt legacy file
        HttpHeaders hdr = new HttpHeaders();
        hdr.set("X-API-Key", API_KEY);
        ResponseEntity<byte[]> readResp = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.GET, new HttpEntity<>(hdr), byte[].class);
        assertEquals(HttpStatus.OK, readResp.getStatusCode());
        assertArrayEquals(legacyBytes, readResp.getBody());

        backgroundScrubber.scrub();
        long deadline = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < deadline) {
            if (legacySha.equals(ChecksumUtil.sha256File(legacyPath))) {
                break;
            }
            Thread.sleep(50);
        }
        assertEquals(legacySha, ChecksumUtil.sha256File(legacyPath), "Legacy .v1.dat must repair to exact checksum");
        try (var q = Files.list(Path.of(dataDir, "quarantine"))) {
            assertTrue(q.anyMatch(p -> p.getFileName().toString().contains(".v1.")),
                    "Corrupt legacy .v1.dat must be quarantined");
        }
    }

    @Test
    void perKeyQuotaAndDiskHeadroomRejectWith507() {
        // Test per-key limit (vault.storage.max-per-key-bytes = 524288 = 512 KiB).
        // Overwriting an existing key with equal-size payload must succeed (no double-counting old version before GC).
        byte[] payload300k = deterministicBytes(300 * 1024);
        String key = "quota/capped-key.bin";
        HttpHeaders hdr = new HttpHeaders();
        hdr.set("X-API-Key", API_KEY);
        hdr.setContentType(MediaType.APPLICATION_OCTET_STREAM);

        ResponseEntity<Map> first = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.PUT, new HttpEntity<>(payload300k, hdr), Map.class);
        assertEquals(HttpStatus.CREATED, first.getStatusCode());

        ResponseEntity<Map> overwrite = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.PUT, new HttpEntity<>(payload300k, hdr), Map.class);
        assertEquals(HttpStatus.CREATED, overwrite.getStatusCode(),
                "Equal-size overwrite must not return 507 before GC removes superseded version: " + overwrite.getBody());

        // A single incoming payload larger than vault.storage.max-per-key-bytes (600 KiB > 512 KiB) -> 507 INSUFFICIENT_STORAGE
        byte[] payload600k = deterministicBytes(600 * 1024);
        ResponseEntity<Map> oversized = restTemplate.exchange(
                "/api/v1/objects?key=" + key, HttpMethod.PUT, new HttpEntity<>(payload600k, hdr), Map.class);
        assertEquals(HttpStatus.INSUFFICIENT_STORAGE, oversized.getStatusCode(),
                "Exceeding per-key quota must reject with 507 INSUFFICIENT_STORAGE: " + oversized.getBody());
        assertEquals("INSUFFICIENT_STORAGE", oversized.getBody().get("code"));

        // Direct unit check on UploadSpooler disk-headroom guard
        com.vault.node.service.UploadSpooler strictHeadroom = new com.vault.node.service.UploadSpooler(
                10_000_000L, 65536L, Long.MAX_VALUE / 2, 0L, dataDir);
        assertThrows(com.vault.node.service.UploadSpooler.StorageQuotaExceededException.class,
                () -> strictHeadroom.validateDiskHeadroom(4096));
    }

    @Test
    void replicaInsufficientDiskHeadroomReturns507() {
        // Confirm LocalStorageService and InternalController both use vault.node.data-dir
        assertEquals(dataDir, org.springframework.test.util.ReflectionTestUtils.getField(localStorageService, "dataDirStr"));
        assertEquals(dataDir, org.springframework.test.util.ReflectionTestUtils.getField(internalController, "dataDirStr"));

        // 1. Real InternalController on this node rejects /internal/replicate with 507 when minFreeDiskBytes exceeds usable disk
        byte[] payload = deterministicBytes(4096);
        String checksum = ChecksumUtil.sha256(payload);
        long version = metadataService.claimVersion(
                "disk/headroom-direct.bin", payload.length, checksum, nodeState.getCurrentTerm(),
                DurabilityTier.STANDARD, 65536L, 1, null);
        Object originalMinFree = org.springframework.test.util.ReflectionTestUtils.getField(
                internalController, "minFreeDiskBytes");
        try {
            org.springframework.test.util.ReflectionTestUtils.setField(
                    internalController, "minFreeDiskBytes", Long.MAX_VALUE / 4);
            HttpHeaders replHeaders = new HttpHeaders();
            replHeaders.set("X-Vault-Node-Secret", nodeSecret);
            replHeaders.set("X-Vault-Object-Id", "disk/headroom-direct.bin");
            replHeaders.set("X-Vault-Version", String.valueOf(version));
            replHeaders.set("X-Vault-Checksum", checksum);
            replHeaders.set("X-Vault-Term", String.valueOf(nodeState.getCurrentTerm()));
            replHeaders.setContentLength(payload.length);
            ResponseEntity<String> replResp = restTemplate.exchange(
                    "/internal/replicate", HttpMethod.POST, new HttpEntity<>(payload, replHeaders), String.class);
            assertEquals(HttpStatus.INSUFFICIENT_STORAGE, replResp.getStatusCode(),
                    "Replica with huge min-free-disk-bytes must reject /internal/replicate with 507: " + replResp.getBody());
        } finally {
            org.springframework.test.util.ReflectionTestUtils.setField(
                    internalController, "minFreeDiskBytes", originalMinFree);
        }

        // 2. End-to-end PUT: when a required replica (CRITICAL W=3) rejects with 507, client PUT receives 507
        peer2.failReplicateWith507 = true;
        try {
            HttpHeaders putHdr = new HttpHeaders();
            putHdr.set("X-API-Key", API_KEY);
            putHdr.set("X-Vault-Durability", "CRITICAL");
            putHdr.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            ResponseEntity<Map> putResp = restTemplate.exchange(
                    "/api/v1/objects?key=disk/client-replica-507.bin",
                    HttpMethod.PUT, new HttpEntity<>(payload, putHdr), Map.class);
            assertEquals(HttpStatus.INSUFFICIENT_STORAGE, putResp.getStatusCode(),
                    "Write failing quorum due to replica 507 must return 507 INSUFFICIENT_STORAGE: " + putResp.getBody());
        } finally {
            peer2.failReplicateWith507 = false;
        }
    }

    @Test
    void concurrentMultipartPartsExceedingChunkSizeReplicateCleanlyWithFullQuorum() throws Exception {
        var cred = s3CredentialService.createCredential("concurrent-mp", List.of("write", "read"));
        String path = "/s3/mp-concurrent/six-parts.bin";
        String host = "localhost:" + port;

        HttpHeaders initHdr = sign("POST", path, "uploads=", host, EMPTY_SHA256,
                cred.accessKeyId(), cred.secretAccessKey(), Instant.now(), MediaType.APPLICATION_OCTET_STREAM_VALUE);
        ResponseEntity<String> initResp = restTemplate.exchange(
                URI.create("http://" + host + path + "?uploads="),
                HttpMethod.POST, new HttpEntity<>(new byte[0], initHdr), String.class);
        assertEquals(HttpStatus.OK, initResp.getStatusCode());
        String uploadId = extractTag(initResp.getBody(), "UploadId");
        assertNotNull(uploadId);

        // Upload 6 parts concurrently across multiple chunks each (70 KiB -> 2 chunks/part => 12 chunks, total 420 KiB < 512 KiB cap)
        int partCount = 6;
        byte[][] partBytes = new byte[partCount][];
        for (int i = 0; i < partCount; i++) {
            partBytes[i] = deterministicBytes(70 * 1024);
        }

        var executor = java.util.concurrent.Executors.newFixedThreadPool(partCount);
        try {
            List<java.util.concurrent.Future<String>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < partCount; i++) {
                final int partNum = i + 1;
                final byte[] data = partBytes[i];
                futures.add(executor.submit(() -> uploadPart(
                        path, host, cred.accessKeyId(), cred.secretAccessKey(), Instant.now(),
                        partNum, uploadId, data)));
            }
            StringBuilder completeXml = new StringBuilder("<CompleteMultipartUpload>");
            for (int i = 0; i < partCount; i++) {
                String etag = futures.get(i).get();
                completeXml.append("<Part><PartNumber>").append(i + 1).append("</PartNumber><ETag>")
                        .append(etag).append("</ETag></Part>");
            }
            completeXml.append("</CompleteMultipartUpload>");

            String completeQ = "uploadId=" + uploadId;
            byte[] xmlBytes = completeXml.toString().getBytes(StandardCharsets.UTF_8);
            HttpHeaders compHdr = sign("POST", path, completeQ, host, ChecksumUtil.sha256(xmlBytes),
                    cred.accessKeyId(), cred.secretAccessKey(), Instant.now(), MediaType.APPLICATION_XML_VALUE);
            ResponseEntity<String> compResp = restTemplate.exchange(
                    URI.create("http://" + host + path + "?" + completeQ),
                    HttpMethod.POST, new HttpEntity<>(xmlBytes, compHdr), String.class);
            assertEquals(HttpStatus.OK, compResp.getStatusCode(), "Complete failed: " + compResp.getBody());

            List<ObjectChunk> chunks = objectChunkRepository.findOrderedChunks("mp-concurrent/six-parts.bin", 1L);
            assertEquals(12, chunks.size());
            assertEquals(12, chunks.stream().map(ObjectChunk::getChunkIndex).distinct().count());

            HttpHeaders getHdr = sign("GET", path, "", host, EMPTY_SHA256,
                    cred.accessKeyId(), cred.secretAccessKey(), Instant.now(), null);
            ResponseEntity<byte[]> getResp = restTemplate.exchange(
                    URI.create("http://" + host + path), HttpMethod.GET, new HttpEntity<>(getHdr), byte[].class);
            assertEquals(HttpStatus.OK, getResp.getStatusCode());
            ByteArrayOutputStream expectedFull = new ByteArrayOutputStream();
            for (byte[] p : partBytes) {
                expectedFull.writeBytes(p);
            }
            assertArrayEquals(expectedFull.toByteArray(), getResp.getBody());

            // P1: inspectObject reports real chunked metadata + node addresses instead of 0 replicas
            HttpHeaders adminHdr = new HttpHeaders();
            adminHdr.set("X-API-Key", API_KEY);
            ResponseEntity<Map> inspectResp = restTemplate.exchange(
                    "/api/v1/objects/inspect?key=mp-concurrent/six-parts.bin",
                    HttpMethod.GET, new HttpEntity<>(adminHdr), Map.class);
            assertEquals(HttpStatus.OK, inspectResp.getStatusCode(), String.valueOf(inspectResp.getBody()));
            assertEquals(Boolean.TRUE, inspectResp.getBody().get("chunked"));
            assertEquals(12, inspectResp.getBody().get("chunkCount"));
            assertEquals(3, inspectResp.getBody().get("healthyReplicas"));
            assertEquals(Boolean.FALSE, inspectResp.getBody().get("degradedPlacement"));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> locs = (List<Map<String, Object>>) inspectResp.getBody().get("replicaLocations");
            assertEquals(3, locs.size());
            assertTrue(locs.stream().allMatch(l -> l.get("address") != null && !l.get("address").toString().isBlank()),
                    "inspectObject replicaLocations must include node address");

            // P1: MAX(version) filter keeps ACTIVE v1 visible in list/rebalance even when FAILED v2 exists
            ObjectMeta failedV2 = new ObjectMeta();
            failedV2.setObjectId("mp-concurrent/six-parts.bin");
            failedV2.setVersion(2L);
            failedV2.setSizeBytes(10L);
            failedV2.setChecksumSha256(ChecksumUtil.sha256("fail".getBytes(StandardCharsets.UTF_8)));
            failedV2.setTerm(nodeState.getCurrentTerm());
            failedV2.setDurabilityTier(DurabilityTier.STANDARD);
            failedV2.setStatus(ObjectStatus.FAILED);
            metadataIntegrityService.sign(failedV2);
            objectMetaRepository.saveAndFlush(failedV2);

            ResponseEntity<Map> listResp = restTemplate.exchange(
                    "/api/v1/objects?prefix=mp-concurrent/",
                    HttpMethod.GET, new HttpEntity<>(adminHdr), Map.class);
            assertEquals(HttpStatus.OK, listResp.getStatusCode());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> listed = (List<Map<String, Object>>) listResp.getBody().get("objects");
            assertEquals(1, listed.size(), "FAILED v2 must never hide live ACTIVE v1 from listObjects");
            assertEquals("mp-concurrent/six-parts.bin", listed.get(0).get("objectId"));
        } finally {
            executor.shutdownNow();
        }
    }

    private PeerServerHandle startPeerServer(UUID peerId) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        PeerServerHandle handle = new PeerServerHandle(peerId, server);
        server.createContext("/internal/replicate", ex -> {
            byte[] body = ex.getRequestBody().readAllBytes();
            if ("DELETE".equals(ex.getRequestMethod())) {
                ex.sendResponseHeaders(200, -1);
                ex.close();
                return;
            }
            handle.replicateCallCount.incrementAndGet();
            if (handle.onChunkReplicate != null) {
                handle.onChunkReplicate.run();
            }
            if (handle.failReplicateWith507) {
                ex.sendResponseHeaders(507, -1);
                ex.close();
                return;
            }
            if (handle.failReplicate) {
                ex.sendResponseHeaders(500, -1);
                ex.close();
                return;
            }
            String objectId = ex.getRequestHeaders().getFirst("X-Vault-Object-Id");
            long version = Long.parseLong(ex.getRequestHeaders().getFirst("X-Vault-Version"));
            String chunkHeader = ex.getRequestHeaders().getFirst("X-Vault-Chunk-Index");
            String checksum = ex.getRequestHeaders().getFirst("X-Vault-Checksum");
            if (chunkHeader != null && !chunkHeader.isBlank()) {
                int chunkIdx = Integer.parseInt(chunkHeader.trim());
                handle.store.put(objectId + ":v" + version + ":c" + chunkIdx, body);
                ObjectChunkReplica cr = new ObjectChunkReplica();
                cr.setObjectId(objectId);
                cr.setVersion(version);
                cr.setChunkIndex(chunkIdx);
                cr.setNodeId(peerId);
                cr.setChecksumSha256(checksum);
                objectChunkReplicaRepository.saveAndFlush(cr);
            } else {
                handle.store.put(objectId + ":v" + version, body);
                Replica r = new Replica();
                r.setObjectId(objectId);
                r.setVersion(version);
                r.setNodeId(peerId);
                r.setChecksumSha256(checksum);
                replicaRepository.saveAndFlush(r);
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.createContext("/internal/repair-push", ex -> {
            byte[] body = ex.getRequestBody().readAllBytes();
            String objectId = ex.getRequestHeaders().getFirst("X-Vault-Object-Id");
            long version = Long.parseLong(ex.getRequestHeaders().getFirst("X-Vault-Version"));
            String chunkHeader = ex.getRequestHeaders().getFirst("X-Vault-Chunk-Index");
            String checksum = ex.getRequestHeaders().getFirst("X-Vault-Checksum");
            if (chunkHeader != null && !chunkHeader.isBlank()) {
                int chunkIdx = Integer.parseInt(chunkHeader.trim());
                handle.store.put(objectId + ":v" + version + ":c" + chunkIdx, body);
                ObjectChunkReplica cr = new ObjectChunkReplica();
                cr.setObjectId(objectId);
                cr.setVersion(version);
                cr.setChunkIndex(chunkIdx);
                cr.setNodeId(peerId);
                cr.setChecksumSha256(checksum);
                cr.setStatus(ReplicaStatus.HEALTHY);
                objectChunkReplicaRepository.saveAndFlush(cr);
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.createContext("/internal/objects", ex -> {
            Map<String, String> params = parseQuery(ex.getRequestURI().getQuery());
            String key = params.get("key");
            String ver = params.get("version");
            String c = params.get("chunkIndex");
            String lookup = c != null ? (key + ":v" + ver + ":c" + c) : (key + ":v" + ver);
            byte[] data = handle.store.getOrDefault(lookup, new byte[0]);
            ex.sendResponseHeaders(200, data.length);
            try (var os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        server.createContext("/internal/gc", ex -> {
            Map<String, String> params = parseQuery(ex.getRequestURI().getQuery());
            String key = params.get("key");
            String ver = params.get("version");
            String c = params.get("chunkIndex");
            if (key != null && ver != null) {
                if (c != null) {
                    handle.store.remove(key + ":v" + ver + ":c" + c);
                    objectChunkReplicaRepository.deleteById(new com.vault.node.model.ObjectChunkReplicaId(
                            key, Long.parseLong(ver), Integer.parseInt(c), peerId));
                } else {
                    handle.store.remove(key + ":v" + ver);
                    replicaRepository.deleteById(new com.vault.node.model.ReplicaId(key, Long.parseLong(ver), peerId));
                }
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.start();
        return handle;
    }

    private String uploadPart(
            String path, String host, String accessKey, String secretKey, Instant ts,
            int partNumber, String uploadId, byte[] bytes) {
        String query = "partNumber=" + partNumber + "&uploadId=" + uploadId;
        HttpHeaders hdr = sign("PUT", path, query, host, ChecksumUtil.sha256(bytes),
                accessKey, secretKey, ts, MediaType.APPLICATION_OCTET_STREAM_VALUE);
        ResponseEntity<String> resp = restTemplate.exchange(
                URI.create("http://localhost:" + port + path + "?" + query),
                HttpMethod.PUT, new HttpEntity<>(bytes, hdr), String.class);
        assertEquals(HttpStatus.OK, resp.getStatusCode(), "UploadPart failed: " + resp.getBody());
        return resp.getHeaders().getETag();
    }

    private void saveNode(UUID id, String addr) {
        Node n = nodeRepository.findById(id).orElseGet(Node::new);
        n.setNodeId(id);
        n.setAddress(addr);
        n.setStatus(NodeStatus.UP);
        n.setLastHeartbeat(OffsetDateTime.now());
        nodeRepository.saveAndFlush(n);
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> map = new java.util.HashMap<>();
        if (query == null) return map;
        for (String p : query.split("&")) {
            int eq = p.indexOf('=');
            if (eq > 0) {
                map.put(p.substring(0, eq),
                        java.net.URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8));
            }
        }
        return map;
    }

    private static byte[] deterministicBytes(int size) {
        byte[] out = new byte[size];
        for (int i = 0; i < size; i++) {
            out[i] = (byte) ((i * 31 + (i >> 7)) & 0xFF);
        }
        return out;
    }

    private static String extractTag(String xml, String tag) {
        Matcher m = Pattern.compile("<" + tag + ">([^<]+)</" + tag + ">").matcher(xml);
        return m.find() ? m.group(1) : null;
    }

    private static HttpHeaders sign(
            String method, String uriPath, String query, String host, String payloadSha256,
            String accessKey, String secretKey, Instant now, String contentType) {
        String amzDate = AMZ_DATE_FMT.format(now);
        String dateStamp = DATE_STAMP_FMT.format(now);
        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadSha256 + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
        String canonicalRequest = method + "\n" + uriPath + "\n" + query + "\n"
                + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadSha256;
        String scope = dateStamp + "/us-east-1/s3/aws4_request";
        String sts = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + ChecksumUtil.sha256(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        byte[] kDate = hmac(("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8), dateStamp);
        byte[] kRegion = hmac(kDate, "us-east-1");
        byte[] kService = hmac(kRegion, "s3");
        byte[] kSigning = hmac(kService, "aws4_request");
        String sig = HexFormat.of().formatHex(hmac(kSigning, sts));

        HttpHeaders hdr = new HttpHeaders();
        hdr.set("Host", host);
        hdr.set("x-amz-date", amzDate);
        hdr.set("x-amz-content-sha256", payloadSha256);
        hdr.set("Authorization",
                "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                        + ", SignedHeaders=" + signedHeaders + ", Signature=" + sig);
        if (contentType != null) {
            hdr.set(HttpHeaders.CONTENT_TYPE, contentType);
        }
        return hdr;
    }

    private static byte[] hmac(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void deleteDirQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var w = Files.walk(dir)) {
            w.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {}
    }
}
